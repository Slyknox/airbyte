"""Runs the same syncs through a plain and a gated destination inside a real Airbyte, injecting the same faults into both.

The gated image runs as another version of the built-in destination, so all plain syncs run first. The original version is put back
at the end. Do not use an Airbyte that has other connections to the same kind of destination.

    python evidence/run_platform.py --api http://localhost:8001 --kubectl "kubectl" \
        --source gate-evidence/source:1 --plain airbyte/destination-postgres:3.0.24 --gated airbyte/destination-postgres:3.0.24-gated

Needs an Airbyte with `global.jobs.kube.localVolume.enabled: true`, an `airbyte-local-pvc` claim in its namespace, login turned off,
and the three images available to the cluster. Build the source with:

    docker build -t gate-evidence/source:1 -f evidence/platform_source.Dockerfile evidence

Takes about fifteen minutes, because every sync starts new pods. Exits non-zero if any expectation fails.
"""

from __future__ import annotations

import argparse
import json
import posixpath
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any

from run_e2e import CASES, USERS


POSTGRES = """
apiVersion: v1
kind: Pod
metadata: {name: NAME, labels: {app: NAME}}
spec: {containers: [{name: db, image: "postgres:16-alpine", imagePullPolicy: IfNotPresent, env: [{name: POSTGRES_PASSWORD, value: p}]}]}
---
apiVersion: v1
kind: Service
metadata: {name: NAME}
spec: {selector: {app: NAME}, ports: [{port: 5432}]}
"""

# Shares the volume with the connectors, so it can leave the alert settings where the gate looks for them.
RECEIVER = """
apiVersion: v1
kind: Pod
metadata: {name: NAME-alerts, labels: {app: NAME-alerts}}
spec:
  securityContext: {runAsUser: 1000}
  containers: [{name: receiver, image: "IMAGE", imagePullPolicy: IfNotPresent, command: [python, -c, CODE],
                volumeMounts: [{name: local, mountPath: /local}]}]
  volumes: [{name: local, persistentVolumeClaim: {claimName: airbyte-local-pvc}}]
---
apiVersion: v1
kind: Service
metadata: {name: NAME-alerts}
spec: {selector: {app: NAME-alerts}, ports: [{name: slack, port: 8080}, {name: mail, port: 2500}]}
"""
SETTINGS = "/local/pipeline-gate/alerts.json"
# What people should hear after each fault. Airbyte reports none of these as a problem with the data.
ALERTS = {
    "no fault": None,
    "email renamed upstream": "Sync blocked",
    "source returns no users": "Sync blocked",
    # Airbyte's retry puts this right, so the only news is that the block from the fault before it is over.
    "300 records lost in transit": "Sync is passing again",
    "1% of records mistyped": "some records quarantined",
}


class Airbyte:
    def __init__(self, url: str) -> None:
        self.url = url.rstrip("/") + "/api/v1/"

    def call(self, path: str, **body: Any) -> dict:
        request = urllib.request.Request(self.url + path, json.dumps(body).encode(), {"Content-Type": "application/json"})
        try:
            with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=300) as response:
                return json.loads(response.read() or b"{}")
        except urllib.error.HTTPError as e:
            raise SystemExit(f"{path}: {e.code} {e.read().decode()[:1500]}") from e


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ("api", "source", "plain", "gated"):
        p.add_argument(f"--{name}", required=True)
    p.add_argument("--kubectl", default="kubectl", help="command prefix, e.g. 'docker exec -i k3s kubectl'")
    p.add_argument("--namespace", default="airbyte")
    args = p.parse_args()
    kubectl = [*shlex.split(args.kubectl), "-n", args.namespace]
    api = Airbyte(args.api)
    name = f"gate-evidence-{uuid.uuid4().hex[:6]}"

    subprocess.run([*kubectl, "apply", "-f", "-"], input=POSTGRES.replace("NAME", name), text=True, check=True, capture_output=True)
    subprocess.run([*kubectl, "wait", "--for=condition=Ready", f"pod/{name}", "--timeout=90s"], check=True, capture_output=True)

    code = json.dumps((Path(__file__).parent / "receiver.py").read_text())
    receiver = RECEIVER.replace("NAME", name).replace("IMAGE", args.source).replace("CODE", code)
    subprocess.run([*kubectl, "apply", "-f", "-"], input=receiver, text=True, check=True, capture_output=True)
    subprocess.run([*kubectl, "wait", "--for=condition=Ready", f"pod/{name}-alerts", "--timeout=90s"], check=True, capture_output=True)
    settings = {
        "slack": {"webhook_url": f"http://{name}-alerts:8080/"},
        "email": {"host": f"{name}-alerts", "port": 2500, "security": "none", "from": "gate@example.com", "to": "data@example.com"},
    }
    # noclobber: never replace settings that somebody uses.
    script = f"set -C; mkdir -p {posixpath.dirname(SETTINGS)} && cat > {SETTINGS}"
    in_receiver = [*kubectl, "exec", "-i", f"{name}-alerts", "--"]
    subprocess.run([*in_receiver, "sh", "-c", script], input=json.dumps(settings), text=True, check=True)

    def alerts() -> list[dict[str, str]]:
        log = subprocess.run([*kubectl, "logs", f"{name}-alerts"], capture_output=True, text=True, check=True).stdout
        return [json.loads(line) for line in log.splitlines()[1:]]

    page = {"pageSize": 1, "rowOffset": 0}
    workspaces = api.call("workspaces/list_by_organization_id", organizationId=str(uuid.UUID(int=0)), pagination=page)
    workspace = workspaces["workspaces"][0]["workspaceId"]

    def custom(kind: str, image: str) -> str:
        repository, tag = image.rsplit(":", 1)
        definition = {"name": f"{name} {repository}", "dockerRepository": repository, "dockerImageTag": tag, "documentationUrl": ""}
        created = api.call(f"{kind}_definitions/create_custom", workspaceId=workspace, **{f"{kind}Definition": definition})
        return created[f"{kind}DefinitionId"]

    def built_in(image: str) -> str:
        for d in api.call("destination_definitions/list")["destinationDefinitions"]:
            if f"{d['dockerRepository']}:{d['dockerImageTag']}" == image and not d.get("custom"):
                return d["destinationDefinitionId"]
        raise SystemExit(f"{image} is not the version of a destination that this Airbyte ships with")

    definition = built_in(args.plain)
    if args.gated.rsplit(":", 1)[0] != args.plain.rsplit(":", 1)[0]:
        raise SystemExit("the gated image must differ from the plain one only in its tag")

    def use(image: str) -> None:
        tag = image.rsplit(":", 1)[1]
        api.call("destination_definitions/update", destinationDefinitionId=definition, workspaceId=workspace, dockerImageTag=tag)

    def source_config(fault: str) -> dict:
        return {"count": USERS, "seed": 7, "records_per_slice": 500, "parallelism": 1, "fault": fault}

    # One source for each side: Airbyte makes two connections that share a source take turns at schema discovery.
    source_definition = custom("source", args.source)
    sources = {
        label: api.call(
            "sources/create",
            name=f"{name} {label}",
            workspaceId=workspace,
            sourceDefinitionId=source_definition,
            connectionConfiguration=source_config("no fault"),
        )["sourceId"]
        for label in ("plain", "gated")
    }

    connections = {}
    for label, source in sources.items():
        found = api.call("sources/discover_schema", sourceId=source, disable_cache=True)
        catalog = {"streams": [s for s in found["catalog"]["streams"] if s["stream"]["name"] == "users"]}
        for stream in catalog["streams"]:
            stream["config"] |= {"selected": True, "syncMode": "full_refresh", "destinationSyncMode": "overwrite"}
        config = {"host": name, "port": 5432, "database": "postgres", "schema": label, "username": "postgres", "password": "p"}
        destination = api.call(
            "destinations/create",
            name=f"{name} {label}",
            workspaceId=workspace,
            destinationDefinitionId=definition,
            connectionConfiguration={
                **config,
                "ssl": False,
                "ssl_mode": {"mode": "disable"},
                "tunnel_method": {"tunnel_method": "NO_TUNNEL"},
            },
        )["destinationId"]
        connections[label] = api.call(
            "connections/create",
            name=f"{name} {label}",
            sourceId=source,
            destinationId=destination,
            sourceCatalogId=found["catalogId"],
            syncCatalog=catalog,
            namespaceDefinition="destination",
            scheduleType="manual",
            status="active",
        )["connectionId"]

    def sync(label: str, fault: str) -> dict[str, Any]:
        api.call("sources/update", sourceId=sources[label], name=f"{name} {label}", connectionConfiguration=source_config(fault))
        job = api.call("connections/sync", connectionId=connections[label])["job"]["id"]
        while (info := api.call("jobs/get_without_logs", id=job))["job"]["status"] in ("pending", "running", "incomplete"):
            time.sleep(2)
        attempts = [a.get("attempt", a) for a in info["attempts"]]
        # The sync ID tells rows of this job from identical rows that an earlier job left behind.
        query = f"select count(*), count(email), count(*) filter (where _airbyte_meta->>'sync_id' = '{job}') from {label}.users"
        command = [*kubectl, "exec", name, "--", "psql", "-U", "postgres", "-At", "-F", " ", "-c", query]
        rows, emails, new = map(int, subprocess.run(command, capture_output=True, text=True, check=True).stdout.split())
        failures = [f for a in attempts for f in (a.get("failureSummary") or {}).get("failures", [])]
        told = [f"{f.get('failureOrigin')}/{f.get('failureType')}: {f.get('externalMessage')}" for f in failures]
        return {"result": (info["job"]["status"], len(attempts), rows, emails, new), "told": told, "stats": attempts[-1].get("totalStats")}

    lost = "300 records lost in transit"
    good = ("succeeded", 1, USERS, USERS, USERS)
    outcomes: dict[str, dict[str, dict]] = {"plain": {}, "gated": {}}
    try:
        for label in connections:
            use(getattr(args, label))
            for _ in range(5 if label == "gated" else 1):
                assert (outcome := sync(label, "no fault"))["result"] == good, outcome
            for fault, *_ in CASES:
                before = len(alerts())
                outcomes[label][fault] = sync(label, fault)
                outcomes[label][fault]["alerts"] = alerts()[before:]
                print(f"{label}: {fault}: {outcomes[label][fault]}", file=sys.stderr, flush=True)
    finally:
        use(args.plain)
        subprocess.run([*in_receiver, "rm", "-f", SETTINGS], check=False)

    wrong = 0
    print("Job status, attempts, rows, rows with email, rows written by this job\n")
    print("| Fault | Plain | Gated | As expected |\n| --- | --- | --- | --- |")
    for fault, _, (plain_rows, plain_emails), (gated_rows, gated_emails), gate_code in CASES:
        plain, gated = (outcomes[label][fault]["result"] for label in ("plain", "gated"))
        if fault == lost:  # Airbyte retries by itself, and the source sends everything the second time.
            expected = plain[1:] == gated[1:] == (2, USERS, USERS, USERS) and gated[0] == "succeeded"
        else:
            blocked = ("failed", 1, gated_rows, gated_emails, 0)
            passed = ("succeeded", 1, gated_rows, gated_emails, gated_rows)
            expected = plain == ("succeeded", 1, plain_rows, plain_emails, plain_rows) and gated == (blocked if gate_code else passed)
        wrong += not expected
        print(f"| {fault} | {', '.join(map(str, plain))} | {', '.join(map(str, gated))} | {'yes' if expected else 'NO'} |")
    print("\nAlerts from the gated side, in Slack and by email\n\n| Fault | Alert | As expected |\n| --- | --- | --- |")
    for fault, title in ALERTS.items():
        sent = outcomes["gated"][fault]["alerts"]
        expected = [title] if title else []
        good = not outcomes["plain"][fault]["alerts"] and all(
            len(texts) == len(expected) and all(e in t for e, t in zip(expected, texts, strict=True))
            for texts in ([a["text"] for a in sent if a["kind"] == kind] for kind in ("slack", "mail"))
        )
        wrong += not good
        print(f"| {fault} | {'; '.join(expected) or 'none'} | {'yes' if good else f'NO: {sent}'} |")
    subprocess.run([*kubectl, "delete", "pod,service", name, f"{name}-alerts", "--now"], check=False, capture_output=True)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
