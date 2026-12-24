"""Runs a gated destination image and the image it was built from against a real server, injecting the same faults into both.

    python evidence/run_image.py --source airbyte/source-faker:7.2.2 \
        --plain airbyte/destination-postgres:3.0.24 --gated destination-postgres-gated:3.0.24

destinations.py lists the destinations it knows. Needs only Docker. Exits non-zero if the gate does not do what it should. What the
plain image does is recorded, not judged, except that it must work when there is no fault.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

from destinations import TARGETS, Target
from run_e2e import CASES, USERS, rename_email


def docker(*args: str, **kwargs: Any) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, **kwargs)


def messages(output: bytes) -> list[dict]:
    return [json.loads(line) for line in output.splitlines() if line.startswith(b"{")]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "plain", "gated"):
        p.add_argument(f"--{name}", required=True)
    args = p.parse_args()
    kind = args.plain.rsplit(":", 1)[0].rsplit("destination-", 1)[-1]
    if kind not in TARGETS:
        p.error(f"no setup for {kind}; destinations.py has {', '.join(TARGETS)}")
    name = f"gate-evidence-{uuid.uuid4().hex[:8]}"
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        tmp.chmod(0o755)
        try:
            docker("network", "create", name, check=True)
            docker("volume", "create", name, check=True)
            # The gated image puts its directory on the empty volume. File destinations also write next to it, as uid 1000.
            docker("run", "--rm", "-u", "0", "-v", f"{name}:/local", "--entrypoint", "chmod", args.gated, "777", "/local", check=True)
            target = TARGETS[kind]
            docker("run", "-d", "--name", name, "--network", name, "-v", f"{name}:/local", *target.server, check=True)
            return compare(args, target, name, tmp, ["--network", name])
        finally:
            docker("rm", "-fv", name)
            docker("volume", "rm", name)
            docker("network", "rm", name)


def compare(args: argparse.Namespace, target: Target, name: str, tmp: Path, options: list[str]) -> int:
    """`options` are extra `docker run` arguments for the destination. A server, if there is one, is the container called `name`."""
    source_config = {"count": USERS, "seed": 7, "records_per_slice": 500, "parallelism": 1}
    (tmp / "source.json").write_text(json.dumps(source_config))
    source = ["run", "--rm", "-v", f"{tmp}:/work:ro", args.source]
    found = messages(docker(*source, "discover", "--config", "/work/source.json", check=True).stdout)
    streams = [s for m in found if m["type"] == "CATALOG" for s in m["catalog"]["streams"] if s["name"] in ("users", "products")]

    def write_catalog(generation: int) -> None:
        # Airbyte calls an overwrite "append" for destinations that support refreshes, and tells them by the minimum generation.
        shared: dict[str, Any] = {"sync_mode": "full_refresh", "destination_sync_mode": "overwrite", "primary_key": [["id"]]}
        if target.refreshes:
            shared |= {"destination_sync_mode": "append"}
            shared |= {"generation_id": generation, "minimum_generation_id": generation, "sync_id": generation}
        for side in ("plain", "gated"):
            named = [{**s, "namespace": side} if target.namespace else s for s in streams]
            (tmp / f"{side}-catalog.json").write_text(json.dumps({"streams": [{"stream": s, **shared} for s in named]}))

    write_catalog(1)
    read = docker(*source, "read", "--config", "/work/source.json", "--catalog", "/work/plain-catalog.json", check=True).stdout.splitlines()
    deadline = time.time() + 120
    while target.server and docker("exec", name, *target.ready).returncode:
        assert time.time() < deadline, "the server did not start"
        time.sleep(1)
    for side in ("plain", "gated"):
        (tmp / f"{side}.json").write_text(json.dumps(target.config(name, side)))
        if target.server:
            docker("exec", name, *target.setup(side), check=True)

    def count(side: str) -> tuple[tuple[int, int], str]:
        how = target.count(side)
        if isinstance(how, tuple):
            return how, ""
        counted = docker("exec", name, *how)
        return target.parse(counted.stdout.decode()) if counted.returncode == 0 else (-1, -1), counted.stderr.decode()[-500:]

    def renamed(message: dict, side: str) -> dict:
        if target.namespace:
            if message["type"] == "RECORD":
                message["record"]["namespace"] = side
            elif message["type"] == "STATE":
                message["state"]["stream"]["stream_descriptor"]["namespace"] = side
            elif message["type"] == "TRACE" and "stream_status" in message["trace"]:
                message["trace"]["stream_status"]["stream_descriptor"]["namespace"] = side
        return message

    def sync(side: str, fault: Callable) -> tuple[int, tuple[int, int], int, str]:
        # Airbyte passes on records and checkpoints, and stream statuses only to destinations that support refreshes.
        kinds = {"RECORD", "STATE", "TRACE"} if target.refreshes else {"RECORD", "STATE"}
        sent = [renamed(m, side) for m in fault([json.loads(line) for line in read]) if m["type"] in kinds]
        for m in sent:
            if m["type"] == "RECORD":  # A replayed sync must look new: some destinations skip records that are no newer than the last.
                m["record"]["emitted_at"] = int(time.time() * 1000)
        payload = b"".join(json.dumps(m).encode() + b"\n" for m in sent)
        mounts = ["-v", f"{tmp}:/work:ro", "-v", f"{name}:/local"]
        image = args.gated if side == "gated" else args.plain
        command = ["run", "-i", "--rm", *options, *mounts, image]
        done = docker(*command, "write", "--config", f"/work/{side}.json", "--catalog", f"/work/{side}-catalog.json", input=payload)
        rows, problem = count(side)
        out = messages(done.stdout)
        errors = [m["trace"]["error"]["message"] for m in out if m["type"] == "TRACE" and m["trace"]["type"] == "ERROR"]
        checkpoints = sum(m["type"] == "STATE" for m in out)
        reason = "" if done.returncode == 0 else errors[-1] if errors else (done.stderr or done.stdout).decode()[-1500:]
        return done.returncode, rows, checkpoints, reason or problem

    generation = 1
    for _ in range(5):
        write_catalog(generation)
        code, rows, checkpoints, error = sync("gated", lambda m: m)
        assert (code, rows) == (0, (USERS, USERS)) and checkpoints, f"training sync {generation} failed: {(code, rows, checkpoints, error)}"
        generation += 1

    failures = 0
    print("| Fault | Plain image: exit, rows, rows with email | Gated image: exit, rows, rows with email | As expected |")
    print("| --- | --- | --- | --- |")
    reasons = []
    for case, fault, plain_rows, gated_rows, gate_code in CASES:
        write_catalog(generation)
        generation += 1
        with ThreadPoolExecutor() as pool:
            plain, gated = pool.map(lambda label: sync(label, fault), ("plain", "gated"))
        good = gated[:2] == (gate_code, gated_rows) and (case != "no fault" or plain[:2] == (0, plain_rows))
        # Airbyte resumes from acknowledged checkpoints, so a blocked sync must return none, and it must say why.
        good = good and (gated[2] > 0 if gate_code == 0 else gated[2] == 0 and "Pipeline Gate held back" in gated[3])
        failures += not good
        cells = [f"{r[0]}, {r[1][0]}, {r[1][1]}" for r in (plain, gated)]
        print(f"| {case} | {cells[0]} | {cells[1]} | {'yes' if good else 'NO'} |", flush=True)
        if gated[3] or plain[3]:
            reasons.append(f"{case}: plain {plain[3] or '-'} | gated {gated[3] or '-'}")

    # A person approves the rename that the gate suggests, and the same data then loads with every email in place.
    write_catalog(generation)
    blocked = sync("gated", rename_email)[0]
    stream = "gated.users" if target.namespace else "users"
    decide = f"/opt/pipeline-gate/pipeline-gate accept --state-dir /local/pipeline-gate/auto-* --stream {stream} "
    decide += "--field email --rename-from email_address --reason evidence"
    docker("run", "--rm", "-v", f"{name}:/local", "--entrypoint", "sh", args.gated, "-c", decide, check=True)
    write_catalog(generation + 1)
    repaired = sync("gated", rename_email)
    good = (blocked, *repaired[:2]) == (3, 0, (USERS, USERS)) and repaired[2] > 0
    failures += not good
    print(
        f"\nRename approved, then synced again: exit, rows, rows with email: {repaired[0]}, {repaired[1]}, as expected: {'yes' if good else 'NO'}"
    )
    print("\nWhat Airbyte is told:\n" + "\n".join(reasons))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
