"""Entrypoint of the test source used by run_platform.py: source-faker, with the fault named in its config injected into `read`."""

import json
import os
import subprocess
import sys

from run_e2e import CASES


argv = sys.argv[1:]
if argv[:1] != ["read"]:
    os.execv("/entrypoint.sh", ["/entrypoint.sh", *argv])
with open(argv[argv.index("--config") + 1]) as handle:
    name = json.load(handle).get("fault", "no fault")
if name == "300 records lost in transit" and int(os.environ.get("WORKER_JOB_ATTEMPT", 0)) > 0:
    # Transit faults are temporary: Airbyte's second attempt gets everything.
    name = "no fault"
done = subprocess.run(["/entrypoint.sh", *argv], stdout=subprocess.PIPE, check=True)
messages = [json.loads(line) for line in done.stdout.splitlines()]
for message in {case[0]: case[1] for case in CASES}[name](messages):
    print(json.dumps(message))
