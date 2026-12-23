"""An MCP server (stdio) that lets an AI agent investigate syncs without the power to change them.

Limits enforced in code, not in a prompt:
- no tool returns record contents, so untrusted synced text cannot reach the agent through here;
- the only write is a proposal, which has no effect until a person approves it from the command line;
- every call is audited, and a session has a fixed call allowance.
"""

from __future__ import annotations

import json
import statistics
import sys
from typing import Any, TextIO

from . import __version__
from .contract import diff
from .policy import Policy
from .store import Store, StoreError, now


PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")


def _tool(name: str, description: str, properties: dict[str, Any] | None = None, read_only: bool = True) -> dict[str, Any]:
    return {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties or {},
            "required": sorted(properties or {}),
            "additionalProperties": False,
        },
        "annotations": {"readOnlyHint": read_only, "destructiveHint": False},
    }


TOOLS = [
    _tool("list_runs", "List the 20 most recent sync runs with their verdicts and the reasons for any failure."),
    _tool("get_run", "Get one run in full, including per-stream counts, failures and warnings.", {"run_id": {"type": "string"}}),
    _tool("get_contract", "Get the schema contract that is currently enforced for this connection."),
    _tool("get_budget", "Get this month's usage against the limits, with a typical run's size."),
    _tool("verify_audit_log", "Check that the audit log has not been altered."),
    _tool(
        "propose_field_types",
        "Propose new accepted types for one field. Nothing changes until a person approves the proposal.",
        {
            "stream": {"type": "string"},
            "field": {"type": "string"},
            "types": {
                "type": "array",
                "minItems": 1,
                "items": {"type": "string", "enum": ["string", "integer", "number", "boolean", "object", "array"]},
            },
            "reason": {"type": "string"},
        },
        read_only=False,
    ),
]


class ToolError(ValueError):
    pass


def budget_status(policy: Policy, store: Store, month: str) -> dict[str, Any]:
    runs = store.runs(policy.connection)
    current = [r for r in runs if r["started"].startswith(month)]
    records, size = sum(r["records"] for r in current), sum(r["bytes"] for r in current)
    recent = [r for r in runs if r["passed"]][-10:]
    typical_records = statistics.median([r["records"] for r in recent]) if recent else 0
    typical_bytes = statistics.median([r["bytes"] for r in recent]) if recent else 0
    b = policy.budget
    left = []
    if b.max_records_per_month is not None and typical_records:
        left.append((b.max_records_per_month - records) / typical_records)
    typical_cost = b.cost(int(typical_records), int(typical_bytes))
    if b.max_cost_per_month is not None and typical_cost:
        left.append((b.max_cost_per_month - b.cost(records, size)) / typical_cost)
    return {
        "month": month,
        "runs": len(current),
        "records": records,
        "megabytes": round(size / 1_000_000, 3),
        "cost": round(b.cost(records, size), 4),
        "max_records_per_month": b.max_records_per_month,
        "max_cost_per_month": b.max_cost_per_month,
        "typical_run_records": typical_records,
        "typical_runs_left": max(0, int(min(left))) if left else None,
    }


class Server:
    def __init__(self, policy: Policy, store: Store, max_calls: int = 100) -> None:
        self.policy, self.store, self.calls_left = policy, store, max_calls

    def _validate(self, tool: dict[str, Any], args: Any) -> None:
        schema = tool["inputSchema"]
        if not isinstance(args, dict) or set(args) != set(schema["required"]):
            raise ToolError(f"arguments must be exactly: {', '.join(schema['required']) or 'none'}")
        for name, rule in schema["properties"].items():
            value = args[name]
            if rule["type"] == "string" and (not isinstance(value, str) or not value or len(value) > 500):
                raise ToolError(f"{name} must be text of 1 to 500 characters")
            if rule["type"] == "array" and (not isinstance(value, list) or not value or any(v not in rule["items"]["enum"] for v in value)):
                raise ToolError(f"{name} must list one or more of: {', '.join(rule['items']['enum'])}")

    def call(self, name: str, args: Any) -> Any:
        tool = next((t for t in TOOLS if t["name"] == name), None)
        if tool is None:
            raise ToolError(f"unknown tool {name!r}")
        if self.calls_left <= 0:
            raise ToolError("this session has used its call allowance")
        self.calls_left -= 1
        self.store.audit("agent_call", {"connection": self.policy.connection, "tool": name, "arguments": args})
        self._validate(tool, args)
        return getattr(self, f"_{name}")(**args)

    def _list_runs(self) -> Any:
        return [
            {
                "id": r["id"],
                "started": r["started"],
                "passed": r["passed"],
                "records": r["records"],
                "reasons": r["failures"] + [f"{n}: {f}" for n, s in r["streams"].items() for f in s["failures"]],
            }
            for r in reversed(self.store.runs(self.policy.connection)[-20:])
        ]

    def _get_run(self, run_id: str) -> Any:
        for run in self.store.runs(self.policy.connection):
            if run["id"] == run_id:
                return run
        raise ToolError(f"no run {run_id!r}")

    def _get_contract(self) -> Any:
        return self.store.contracts(self.policy.connection)

    def _get_budget(self) -> Any:
        return budget_status(self.policy, self.store, now()[:7])

    def _verify_audit_log(self) -> Any:
        ok, message = self.store.verify_audit()
        return {"intact": ok, "detail": message}

    def _propose_field_types(self, stream: str, field: str, types: list[str], reason: str) -> Any:
        before = self.store.contracts(self.policy.connection)
        if stream not in before:
            raise ToolError(f"no contract for stream {stream!r}")
        after = json.loads(json.dumps(before))
        after[stream]["fields"][field] = sorted(set(types))
        changes = diff(before, after)
        if not changes:
            raise ToolError("the contract already says that")
        proposal = self.store.propose(self.policy.connection, after, "agent", reason)
        return {"proposal": proposal, "status": "waiting for a person to approve", "changes": changes}

    def handle(self, request: Any) -> dict[str, Any] | None:
        if not isinstance(request, dict) or not isinstance(request.get("method"), str):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
        if "id" not in request:
            return None  # notification
        method, params = request["method"], request.get("params") or {}
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": request["id"]}
        if method == "initialize":
            asked = params.get("protocolVersion") if isinstance(params, dict) else None
            reply["result"] = {
                "protocolVersion": asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "pipeline-guard", "version": __version__},
            }
        elif method == "ping":
            reply["result"] = {}
        elif method == "tools/list":
            reply["result"] = {"tools": TOOLS}
        elif method == "tools/call" and isinstance(params, dict):
            try:
                text, failed = json.dumps(self.call(params.get("name", ""), params.get("arguments") or {}), indent=2), False
            except (ToolError, StoreError) as e:
                text, failed = str(e), True
            reply["result"] = {"content": [{"type": "text", "text": text}], "isError": failed}
        else:
            reply["error"] = {"code": -32601, "message": f"unknown method {method}"}
        return reply

    def serve(self, reader: TextIO = sys.stdin, writer: TextIO = sys.stdout) -> None:
        for line in reader:
            if not line.strip():
                continue
            try:
                reply = self.handle(json.loads(line))
            except json.JSONDecodeError:
                reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "not valid JSON"}}
            if reply is not None:
                print(json.dumps(reply), file=writer, flush=True)
