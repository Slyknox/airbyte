"""Runs the same syncs through a plain and a gated destination inside a real Airbyte, injecting the same faults into both.

    python evidence/run_platform.py --api http://localhost:8001 --kubectl "kubectl" \
        --source gate-evidence/source:1 --plain airbyte/destination-postgres:3.0.24 --gated destination-postgres-gated:3.0.24

Needs an Airbyte with `global.jobs.kube.localVolume.enabled: true`, an `airbyte-local-pvc` claim in its namespace, login turned off,
and the three images available to the cluster. Build the source with:

    docker build -t gate-evidence/source:1 -f evidence/platform_source.Dockerfile evidence

Takes about ten minutes, because every sync starts new pods. Exits non-zero if any expectation fails.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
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

    # The gated image is added the way a user would add it: as a custom destination.
    definitions = {"plain": built_in(args.plain), "gated": custom("destination", args.gated)}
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
            destinationDefinitionId=definitions[label],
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

    def sync(fault: str) -> dict[str, dict]:
        for label, source in sources.items():
            api.call("sources/update", sourceId=source, name=f"{name} {label}", connectionConfiguration=source_config(fault))
        jobs = {label: api.call("connections/sync", connectionId=c)["job"]["id"] for label, c in connections.items()}
        results = {}
        for label, job in jobs.items():
            while (info := api.call("jobs/get_without_logs", id=job))["job"]["status"] in ("pending", "running", "incomplete"):
                time.sleep(3)
            attempts = [a.get("attempt", a) for a in info["attempts"]]
            query = f"select count(*) || ' ' || count(email) from {label}.users"
            command = [*kubectl, "exec", name, "--", "psql", "-U", "postgres", "-Atc", query]
            counted = subprocess.run(command, capture_output=True, text=True).stdout.split()
            failures = [f for a in attempts for f in (a.get("failureSummary") or {}).get("failures", [])]
            results[label] = {
                "status": info["job"]["status"],
                "rows": tuple(map(int, counted)),
                "attempts": len(attempts),
                "stats": attempts[-1].get("totalStats"),
                "told": [f"{f.get('failureOrigin')}/{f.get('failureType')}: {f.get('externalMessage')}" for f in failures],
            }
        return results

    for _ in range(5):
        results = sync("no fault")
        assert all((r["status"], r["rows"]) == ("succeeded", (USERS, USERS)) for r in results.values()), results

    wrong = 0
    print("| Fault | Plain: job, attempts, rows, rows with email | Gated: job, attempts, rows, rows with email | As expected |")
    print("| --- | --- | --- | --- |")
    detail = []
    for fault, _, plain_rows, gated_rows, gate_code in CASES:
        results = sync(fault)
        gated = results["gated"]
        lost = fault == "300 records lost in transit"
        if lost:  # Airbyte retries, and the retry gets everything.
            good = (gated["status"], gated["attempts"], gated["rows"]) == ("succeeded", 2, (USERS, USERS))
        else:
            good = results["plain"]["rows"] == plain_rows and gated["rows"] == gated_rows and gated["attempts"] == 1
            good = good and gated["status"] == ("failed" if gate_code else "succeeded")
        wrong += not good
        cells = [f"{r['status']}, {r['attempts']}, {r['rows'][0]}, {r['rows'][1]}" for r in results.values()]
        print(f"| {fault} | {cells[0]} | {cells[1]} | {'yes' if good else 'NO'} |", flush=True)
        detail += [f"{fault} / {label}: {json.dumps(r['told'])} {json.dumps(r['stats'])}" for label, r in results.items()]
    print("\nWhat Airbyte shows:\n" + "\n".join(detail))
    subprocess.run([*kubectl, "delete", "pod,service", name], check=False, capture_output=True)
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
