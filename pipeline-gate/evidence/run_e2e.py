"""Runs real Airbyte connectors with and without the gate, injecting the same faults into both.

    python evidence/run_e2e.py --source <venv>/bin/source-faker --destination <venv>/bin/destination-duckdb --python <venv>/bin/python

--python must be able to import duckdb. Exits non-zero if any expectation fails.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Callable


ROOT = Path(__file__).resolve().parent.parent
USERS = 2000
QUERY = """
import duckdb, json, sys
con = duckdb.connect(sys.argv[1], read_only=True)
print(json.dumps(con.execute("select count(*), count(json_extract_string(_airbyte_data, '$.email')) from main._airbyte_raw_users").fetchone()))
"""


def is_user(m: dict) -> bool:
    return m["type"] == "RECORD" and m["record"]["stream"] == "users"


def rename_email(messages: list[dict]) -> list[dict]:
    for m in messages:
        if is_user(m):
            m["record"]["data"]["email_address"] = m["record"]["data"].pop("email")
    return messages


def empty(messages: list[dict]) -> list[dict]:
    kept = [m for m in messages if not is_user(m)]
    for m in kept:
        if m["type"] == "STATE" and "sourceStats" in m["state"]:
            if m["state"]["stream"]["stream_descriptor"]["name"] == "users":
                m["state"]["sourceStats"]["recordCount"] = 0.0
    return kept


def lose_records(messages: list[dict]) -> list[dict]:
    dropped = {id(m) for m in [m for m in messages if is_user(m)][500:800]}
    return [m for m in messages if id(m) not in dropped]


def corrupt_one_percent(messages: list[dict]) -> list[dict]:
    for m in [m for m in messages if is_user(m)][::100]:
        m["record"]["data"]["age"] = "unknown"
    return messages


def change_unit(messages: list[dict]) -> list[dict]:
    for m in messages:
        if is_user(m):
            m["record"]["data"]["age"] *= 100
    return messages


# fault, expected (rows, rows with email) when ungated, the same when gated, expected gate exit code
CASES: list[tuple[str, Callable, tuple[int, int], tuple[int, int], int]] = [
    ("no fault", lambda m: m, (USERS, USERS), (USERS, USERS), 0),
    ("email renamed upstream", rename_email, (USERS, 0), (USERS, USERS), 3),
    ("source returns no users", empty, (0, 0), (USERS, USERS), 3),
    ("300 records lost in transit", lose_records, (USERS - 300, USERS - 300), (USERS, USERS), 3),
    ("age sent in another unit, 100 times larger", change_unit, (USERS, USERS), (USERS, USERS), 3),
    ("1% of records mistyped", corrupt_one_percent, (USERS, USERS), (USERS - 20, USERS - 20), 0),
]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "destination", "python"):
        p.add_argument(f"--{name}", required=True, type=lambda s: str(Path(s).absolute()))
    args = p.parse_args()
    env = {**os.environ, "PYTHONPATH": str(ROOT)}

    # The DuckDB connector refuses paths outside /local, its container mount point.
    Path("/local").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="/local") as tmp_name:
        tmp = Path(tmp_name)
        config = tmp / "source.json"
        config.write_text(json.dumps({"count": USERS, "seed": 7, "records_per_slice": 500, "parallelism": 1}))
        found = subprocess.run([args.source, "discover", "--config", str(config)], capture_output=True, text=True, check=True).stdout
        streams = next(m for m in map(json.loads, found.splitlines()) if m["type"] == "CATALOG")["catalog"]["streams"]
        catalog = tmp / "catalog.json"
        configured = [
            {"stream": s, "sync_mode": "full_refresh", "destination_sync_mode": "overwrite", "primary_key": [["id"]]}
            for s in streams
            if s["name"] in ("users", "products")
        ]
        catalog.write_text(json.dumps({"streams": configured}))
        read = [args.source, "read", "--config", str(config), "--catalog", str(catalog)]
        source_output = subprocess.run(read, capture_output=True, check=True).stdout.splitlines()

        def sync(label: str, fault: Callable, gated: bool) -> tuple[int, tuple[int, int]]:
            database = tmp / f"{label}.duckdb"
            destination_config = tmp / f"{label}.json"
            destination_config.write_text(json.dumps({"destination_path": str(database)}))
            command = [args.destination, "write", "--config", str(destination_config), "--catalog", str(catalog)]
            if gated:
                gate = [sys.executable, "-m", "pipeline_gate", "wrap", "--state-dir", str(tmp / f"{label}-state"), "--hold-run", "--"]
                command = gate + command
            payload = b"".join(json.dumps(m).encode() + b"\n" for m in fault([json.loads(line) for line in source_output]))
            code = subprocess.run(command, input=payload, capture_output=True, env=env).returncode
            rows = subprocess.run([args.python, "-c", QUERY, str(database)], capture_output=True, text=True, check=True).stdout
            return code, tuple(json.loads(rows))

        for label, gated in (("plain", False), ("gated", True)):
            for _ in range(5):
                code, rows = sync(label, lambda m: m, gated)
                assert (code, rows) == (0, (USERS, USERS)), (label, code, rows)

        failures = 0
        print("| Fault | Without gate: exit, rows, rows with email | With gate: exit, rows, rows with email | As expected |")
        print("| --- | --- | --- | --- |")
        for name, fault, plain_rows, gated_rows, gate_code in CASES:
            plain, gated_result = sync("plain", fault, False), sync("gated", fault, True)
            good = plain == (0, plain_rows) and gated_result == (gate_code, gated_rows)
            failures += not good
            cells = [f"{c}, {r[0]}, {r[1]}" for c, r in (plain, gated_result)]
            print(f"| {name} | {cells[0]} | {cells[1]} | {'yes' if good else 'NO'} |")
            for label, gated in (("plain", False), ("gated", True)):
                sync(label, lambda m: m, gated)

        # What a person decides after a block, and what follows from it.
        blocked, _ = sync("gated", rename_email, True)
        decide = [sys.executable, "-m", "pipeline_gate", "accept", "--state-dir", str(tmp / "gated-state"), "--stream", "users"]
        decide += ["--field", "email", "--rename-from", "email_address", "--reason", "evidence"]
        subprocess.run(decide, check=True, capture_output=True, env=env)
        repaired = sync("gated", rename_email, True)
        good = blocked == 3 and repaired == (0, (USERS, USERS))
        failures += not good
        print(f"\nRename approved, then synced again: {repaired}, as expected: {'yes' if good else 'NO'}")
        check = [sys.executable, "-m", "pipeline_gate", "status", "--state-dir", str(tmp / "gated-state")]
        ready = subprocess.run(check, capture_output=True, env=env).returncode
        sync("gated", empty, True)
        stopped = subprocess.run(check, capture_output=True, env=env).returncode
        failures += (ready, stopped) != (0, 3)
        print(f"status after a good and after a blocked sync: {ready}, {stopped}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
