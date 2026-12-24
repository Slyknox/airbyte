"""Checks that a person can sign in to the console inside a gated image, see a blocked sync and resolve it.

python evidence/run_console.py --gated airbyte/destination-postgres:3.0.24-gated

The packaged gate does the syncs without a destination. Needs Docker on Linux, because it uses the host's network.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path


GATE = "/opt/pipeline-gate/pipeline-gate"
FIELDS = {"id": {"type": "integer"}, "email": {"type": ["null", "string"]}}
STREAM = {"name": "users", "json_schema": {"type": "object", "properties": FIELDS}, "supported_sync_modes": ["full_refresh"]}
CATALOG = {"streams": [{"stream": STREAM, "sync_mode": "full_refresh", "destination_sync_mode": "overwrite"}]}


def sync(email: object) -> str:
    descriptor = {"name": "users"}
    records = [{"type": "RECORD", "record": {"stream": "users", "emitted_at": 1, "data": {"id": i, "email": email}}} for i in range(100)]
    state = {"type": "STREAM", "stream": {"stream_descriptor": descriptor, "stream_state": {}}, "sourceStats": {"recordCount": 100}}
    status = {"type": "STREAM_STATUS", "emitted_at": 1, "stream_status": {"stream_descriptor": descriptor, "status": "COMPLETE"}}
    return "\n".join(json.dumps(m) for m in (*records, {"type": "STATE", "state": state}, {"type": "TRACE", "trace": status})) + "\n"


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--gated", required=True)
    image = p.parse_args().gated
    name = f"gate-console-{uuid.uuid4().hex[:6]}"
    failures = 0

    def check(what: str, passed: bool) -> None:
        nonlocal failures
        failures += not passed
        print(f"{'pass' if passed else 'FAIL'}  {what}", flush=True)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as directory:
        root = Path(directory) / "state"
        root.mkdir()
        root.chmod(0o777)
        (root / "catalog.json").write_text(json.dumps(CATALOG))
        base = ["docker", "run", "--rm", "-i", "--user", str(os.getuid() or 1000), "--entrypoint", GATE, "-v", f"{root}:/state"]

        def gate(email: object) -> int:
            command = [*base, image, "filter", "--catalog", "/state/catalog.json", "--state-dir", "/state/orders"]
            return subprocess.run(command, input=sync(email), capture_output=True, text=True).returncode

        check("three good syncs pass, then an emptied field is blocked", [gate("a@b.c") for _ in range(3)] + [gate(None)] == [0, 0, 0, 3])
        serve = [*base[:2], "-d", "--name", name, "--network", "host", *base[4:], image, "console", "--state-root", "/state", "--port", "0"]
        subprocess.run(serve, check=True, capture_output=True)
        try:
            link = None
            for _ in range(60):
                logs = subprocess.run(["docker", "logs", name], capture_output=True, text=True)
                link = re.search(r"(http://127\.0\.0\.1:\d+)/#link=(\S+)", logs.stdout + logs.stderr)
                if link:
                    break
                time.sleep(0.5)
            if not link:
                check("the console starts", False)
                return 1

            session = ""

            def call(path: str, body: object = None) -> bytes:
                data = None if body is None else json.dumps(body).encode()
                headers = {"X-Console-Session": session, "Content-Type": "application/json"}
                request = urllib.request.Request(link[1] + path, data, headers)
                return urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=20).read()

            check("the page is in the package", b"<title>Pipeline Gate</title>" in call("/"))
            try:
                call("/api/connections")
                check("nothing is shown without signing in", False)
            except urllib.error.HTTPError as e:
                check("nothing is shown without signing in", e.code == 401)
            first = {"link": link[2], "name": "Ana", "password": "correct horse battery"}
            call("/api/link/use", first)
            session = json.loads(call("/api/sign-in", {"name": "Ana", "password": first["password"]}))["session"]
            check("the first admin can create an account and sign in", bool(session))
            check("the console shows the block", json.loads(call("/api/connections"))[0]["state"] == "blocked")
            body = {"stream": "users", "field": "email", "reason": "evidence"}
            view = json.loads(call("/api/connections/orders/accept", body))
            check(
                "the change can be accepted, and the log names the person",
                (view["state"], view["decisions"][0]["by"]) == ("accepted", "Ana"),
            )
            check("the next sync passes", gate(None) == 0)
            check("the console shows that it passed", json.loads(call("/api/connections"))[0]["state"] == "passed")
        finally:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
