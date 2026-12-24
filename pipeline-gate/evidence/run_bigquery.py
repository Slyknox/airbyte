"""Runs a gated and a plain BigQuery destination against real BigQuery, injecting the same faults into both.

    python evidence/run_bigquery.py --key key.json --source airbyte/source-faker:7.2.2 \
        --plain airbyte/destination-bigquery:3.2.3 --gated gated/bigquery

The service account needs only the role BigQuery User, which lets it create datasets and use those it created. The project needs
billing, because BigQuery refuses the statements that replace a table without it. The test makes three datasets with random names
and deletes them at the end. Behind a proxy, pass what the containers need in --docker, for example --docker="--network host".
"""

from __future__ import annotations

import argparse
import json
import shlex
import sys
import tempfile
import uuid
from pathlib import Path

from bigquery import BigQuery
from destinations import Target
from run_image import compare, docker


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("key", "source", "plain", "gated"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--location", default="US")
    p.add_argument("--docker", default="", help="extra arguments for `docker run`")
    args = p.parse_args()
    key = json.loads(Path(args.key).read_text())
    client = BigQuery(key, args.location)
    name = f"gate_evidence_{uuid.uuid4().hex[:8]}"
    datasets = [f"{name}_{part}" for part in ("plain", "gated", "internal")]

    def count(side: str) -> tuple[int, int]:
        users, emails = client.query(f"select count(*), count(email) from `{name}_{side}`.users")[0]
        return int(users), int(emails)

    target = Target(
        refreshes=True,
        server=[],
        count=count,
        config=lambda _, side: {
            **{"project_id": key["project_id"], "dataset_location": args.location, "dataset_id": f"{name}_{side}"},
            **{"raw_data_dataset": f"{name}_internal", "loading_method": {"method": "Standard"}},
            "credentials_json": json.dumps(key),
        },
    )
    client.query("select 1")  # Fails early if the key does not work.
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        tmp.chmod(0o755)
        try:
            docker("volume", "create", name, check=True)
            docker("run", "--rm", "-u", "0", "-v", f"{name}:/local", "--entrypoint", "chmod", args.gated, "777", "/local", check=True)
            return compare(args, target, name, tmp, shlex.split(args.docker))
        finally:
            docker("volume", "rm", name)
            for dataset in datasets:
                client.query(f"drop schema if exists `{dataset}` cascade")


if __name__ == "__main__":
    sys.exit(main())
