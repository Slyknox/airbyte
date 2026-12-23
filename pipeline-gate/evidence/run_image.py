"""Runs a gated destination image and the image it was built from against a real Postgres, injecting the same faults into both.

    python evidence/run_image.py --source airbyte/source-faker:7.2.2 \
        --plain airbyte/destination-postgres:3.0.24 --gated destination-postgres-gated:3.0.24

Needs only Docker. Exits non-zero if any expectation fails.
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

from run_e2e import CASES, USERS


# This destination counts records itself. It reports the loss, though only after it has replaced the table.
PLAIN_EXIT = {"300 records lost in transit": 1}


def docker(*args: str, **kwargs: Any) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, **kwargs)


def messages(output: bytes) -> list[dict]:
    return [json.loads(line) for line in output.splitlines() if line.startswith(b"{")]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "plain", "gated"):
        p.add_argument(f"--{name}", required=True)
    args = p.parse_args()
    name = f"gate-evidence-{uuid.uuid4().hex[:8]}"
    with tempfile.TemporaryDirectory() as tmp_name:
        tmp = Path(tmp_name)
        tmp.chmod(0o755)
        try:
            docker("network", "create", name, check=True)
            docker("volume", "create", name, check=True)
            docker("run", "-d", "--name", name, "--network", name, "-e", "POSTGRES_PASSWORD=p", "postgres:16-alpine", check=True)
            return compare(args, name, tmp)
        finally:
            docker("rm", "-fv", name)
            docker("volume", "rm", name)
            docker("network", "rm", name)


def compare(args: argparse.Namespace, name: str, tmp: Path) -> int:
    source_config = {"count": USERS, "seed": 7, "records_per_slice": 500, "parallelism": 1}
    (tmp / "source.json").write_text(json.dumps(source_config))
    source = ["run", "--rm", "-v", f"{tmp}:/work:ro", args.source]
    found = messages(docker(*source, "discover", "--config", "/work/source.json", check=True).stdout)
    streams = [s for m in found if m["type"] == "CATALOG" for s in m["catalog"]["streams"] if s["name"] in ("users", "products")]

    def write_catalog(generation: int) -> None:
        shared = {"sync_mode": "full_refresh", "destination_sync_mode": "overwrite", "primary_key": [["id"]]}
        shared |= {"generation_id": generation, "minimum_generation_id": generation, "sync_id": generation}
        (tmp / "catalog.json").write_text(json.dumps({"streams": [{"stream": s, **shared} for s in streams]}))

    write_catalog(1)
    read = docker(*source, "read", "--config", "/work/source.json", "--catalog", "/work/catalog.json", check=True).stdout.splitlines()
    for label in ("plain", "gated"):
        config = {"host": name, "port": 5432, "database": "postgres", "schema": label, "username": "postgres", "password": "p"}
        (tmp / f"{label}.json").write_text(json.dumps({**config, "ssl": False, "ssl_mode": {"mode": "disable"}}))
    while (
        docker(
            "exec", name, "psql", "-h", name, "-U", "postgres", "-c", "select 1", env={"PGPASSWORD": "p", "PATH": "/usr/bin:/bin"}
        ).returncode
        == 1
    ):
        time.sleep(0.5)

    def sync(label: str, fault: Callable) -> tuple[int, tuple[int, int], int, str]:
        payload = b"".join(json.dumps(m).encode() + b"\n" for m in fault([json.loads(line) for line in read]))
        command = [
            "run",
            "-i",
            "--rm",
            "--network",
            name,
            "-v",
            f"{tmp}:/work:ro",
            "-v",
            f"{name}:/local",
            "-e",
            "AIRBYTE_CONNECTION_ID=evidence",
        ]
        image = args.gated if label == "gated" else args.plain
        done = docker(*command, image, "write", "--config", f"/work/{label}.json", "--catalog", "/work/catalog.json", input=payload)
        query = f"select count(*) || ' ' || count(email) from {label}.users"
        counted = docker("exec", name, "psql", "-U", "postgres", "-Atc", query).stdout.split()
        out = messages(done.stdout)
        errors = [m["trace"]["error"]["message"] for m in out if m["type"] == "TRACE" and m["trace"]["type"] == "ERROR"]
        checkpoints = sum(m["type"] == "STATE" for m in out)
        rows = (int(counted[0]), int(counted[1])) if counted else (-1, -1)
        return done.returncode, rows, checkpoints, errors[-1] if errors else done.stderr.decode()[-500:]

    generation = 1
    for _ in range(5):
        write_catalog(generation)
        code, rows, checkpoints, error = sync("gated", lambda m: m)
        assert (code, rows) == (0, (USERS, USERS)) and checkpoints, f"training sync failed: {(code, rows, checkpoints, error)}"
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
        good = plain[:2] == (PLAIN_EXIT.get(case, 0), plain_rows) and gated[:2] == (gate_code, gated_rows)
        # Airbyte resumes from acknowledged checkpoints, so a stream that was blocked must not have any.
        good = good and (gate_code == 0 or bool(gated[3]))
        failures += not good
        cells = [f"{r[0]}, {r[1][0]}, {r[1][1]}" for r in (plain, gated)]
        print(f"| {case} | {cells[0]} | {cells[1]} | {'yes' if good else 'NO'} |", flush=True)
        if gated[3] or plain[3]:
            reasons.append(f"{case}: plain {plain[3] or '-'} | gated {gated[3] or '-'}")
    print("\nWhat Airbyte is told:\n" + "\n".join(reasons))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
