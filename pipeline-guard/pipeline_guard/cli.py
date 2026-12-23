"""Command line. Exit codes: 0 passed, 1 a check or tool failed, 2 bad input, 3 the sync was blocked."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import shlex
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

from .contract import diff, from_catalog
from .engine import Guard
from .mcp import Server, budget_status
from .policy import Policy, PolicyError
from .store import Store, StoreError, now


def _key(name: str) -> bytes | None:
    return os.environ[name].encode() if os.environ.get(name) else None


def _expected(path: str | None) -> list[str]:
    return list(from_catalog(json.loads(Path(path).read_text(encoding="utf-8")))) if path else []


def _summary(run: dict[str, Any]) -> str:
    lines = [f"{'PASSED' if run['passed'] else 'BLOCKED'}  run {run['id']}  {run['records']:,} records  {run['bytes'] / 1e6:,.1f} MB"]
    lines += [f"  {reason}" for reason in run["failures"]]
    for name, stream in run["streams"].items():
        held = f", {stream['quarantined']:,} quarantined" if stream["quarantined"] else ""
        lines.append(f"  {'ok  ' if stream['passed'] else 'FAIL'} {name}: {stream['records']:,} records{held}")
        lines += [f"       {reason}" for reason in stream["failures"]]
        lines += [f"       note: {reason}" for reason in stream["warnings"]]
    return "\n".join(lines)


def _stop(process: subprocess.Popen[str]) -> None:
    process.terminate()
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def _run_staged(args: argparse.Namespace, guard: Guard, store: Store) -> bool:
    """Judge the whole sync on disk first. A blocked run never starts the destination."""
    if not args.destination:
        raise ValueError("--staged needs --destination")
    with tempfile.TemporaryFile("w+", encoding="utf-8", dir=store.root) as stage:
        source = subprocess.Popen(shlex.split(args.source), stdout=subprocess.PIPE, text=True, encoding="utf-8") if args.source else None
        try:
            for line in guard.process(source.stdout if source else sys.stdin):
                stage.write(line + "\n")
            source_ok = guard.failures != [] or source is None or source.wait() == 0
            for line in guard.finish(source_ok):
                stage.write(line + "\n")
        finally:
            if source and source.poll() is None:
                _stop(source)
        if not guard.passed():
            return True
        stage.flush()
        stage.seek(0)
        sys.stdout.flush()
        return subprocess.run(shlex.split(args.destination), stdin=stage).returncode == 0


def run(args: argparse.Namespace, policy: Policy, store: Store) -> int:
    with store.lock(f"run-{policy.connection}", wait=False):
        guard = Guard(policy, store, _expected(args.catalog), _key("PIPELINE_GUARD_PRIVACY_KEY"))
        if args.staged:
            report = guard.report(_run_staged(args, guard, store))
            print(_summary(report), file=sys.stderr)
            return 0 if report["passed"] else 3
        source = destination = None
        source_ok = destination_ok = True
        relay = None
        out = sys.stdout
        try:
            if args.destination:
                destination = subprocess.Popen(
                    shlex.split(args.destination), stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8"
                )
                out = destination.stdin
                # Read the destination's own output while writing to it, or both sides can block.
                relay = threading.Thread(target=lambda: [sys.stdout.write(line) for line in destination.stdout], daemon=True)
                relay.start()
            if args.source:
                source = subprocess.Popen(shlex.split(args.source), stdout=subprocess.PIPE, text=True, encoding="utf-8")
            lines = source.stdout if source else sys.stdin
            try:
                for line in guard.process(lines):
                    out.write(line + "\n")
                if source:
                    if guard.failures:
                        _stop(source)
                    else:
                        source_ok = source.wait() == 0
                for line in guard.finish(source_ok):
                    out.write(line + "\n")
                out.flush()
            except BrokenPipeError:
                destination_ok = False
        finally:
            if source and source.poll() is None:
                _stop(source)
            if destination:
                try:
                    destination.stdin.close()
                except BrokenPipeError:
                    destination_ok = False
                destination_ok = destination.wait() == 0 and destination_ok
                relay.join()
        for stats in guard.streams.values():
            if not stats.closed:
                stats.failures.append("the run stopped before this stream finished")
        report = guard.report(destination_ok)
    print(_summary(report), file=sys.stderr)
    return 0 if report["passed"] else 3


def contract(args: argparse.Namespace, policy: Policy, store: Store) -> int:
    current = store.contracts(policy.connection)
    if args.action == "show":
        print(json.dumps(current, indent=2))
        return 0
    if not args.catalog:
        raise ValueError(f"contract {args.action} needs --catalog")
    wanted = from_catalog(json.loads(Path(args.catalog).read_text(encoding="utf-8")))
    if args.action == "init":
        if current:
            raise ValueError("a contract already exists; use 'contract propose' to change it")
        store.save_contracts(policy.connection, wanted, getpass.getuser(), "created from catalog")
        print(f"contract created for {len(wanted)} stream(s)")
        return 0
    changes = diff(current, wanted)
    for change in changes:
        print(f"{change['severity']:9} {change['stream']}{'.' + change['field'] if change['field'] else ''}: {change['change']}")
    if args.action == "propose" and changes:
        print(f"proposal {store.propose(policy.connection, wanted, getpass.getuser(), args.reason or 'catalog changed')}")
        return 0
    return 1 if any(c["severity"] == "breaking" for c in changes) else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pipeline-guard", description=__doc__)
    parser.add_argument("--policy", required=True, help="policy JSON file")
    parser.add_argument("--state-dir", default=".pipeline-guard", help="where contracts, history and the audit log live")
    commands = parser.add_subparsers(dest="command", required=True)

    p = commands.add_parser("run", help="guard a sync")
    p.add_argument("--source", help="source command; reads standard input when left out")
    p.add_argument("--destination", help="destination command; writes standard output when left out")
    p.add_argument("--catalog", help="configured catalog, so that a stream that never arrives is noticed")

    p.add_argument("--staged", action="store_true", help="check the whole sync on disk before the destination starts")

    p = commands.add_parser("contract", help="show, create, compare or propose the schema contract")
    p.add_argument("action", choices=["show", "init", "diff", "propose"])
    p.add_argument("--catalog")
    p.add_argument("--reason")

    commands.add_parser("approvals", help="list contract changes that wait for a person")
    for name in ("approve", "reject"):
        p = commands.add_parser(name, help=f"{name} a proposed contract change")
        p.add_argument("proposal")

    p = commands.add_parser("override", help="accept an unusual volume for the next run of one stream")
    p.add_argument("stream")
    p.add_argument("--reason", required=True)

    commands.add_parser("budget", help="show this month's usage and how many typical runs are left")
    commands.add_parser("history", help="show recent runs")
    commands.add_parser("verify", help="check the audit log for tampering")
    p = commands.add_parser("mcp", help="serve read-only tools to an AI agent over MCP")
    p.add_argument("--max-calls", type=int, default=100)

    args = parser.parse_args(argv)
    try:
        policy = Policy.load(args.policy)
        store = Store(args.state_dir, _key("PIPELINE_GUARD_AUDIT_KEY"))
        if args.command == "run":
            return run(args, policy, store)
        if args.command == "contract":
            return contract(args, policy, store)
        if args.command == "approvals":
            for proposal_id, item in store.pending().items():
                print(f"{proposal_id}  {item['connection']}  by {item['actor']}: {item['reason']}")
                for c in diff(item["base"], item["contracts"]):
                    print(f"    {c['severity']}: {c['stream']}.{c['field']} {c['change']}")
        elif args.command in ("approve", "reject"):
            store.decide(args.proposal, args.command == "approve", getpass.getuser())
            print(f"{args.proposal} {'approved' if args.command == 'approve' else 'rejected'}")
        elif args.command == "override":
            store.add_override(policy.connection, args.stream, getpass.getuser(), args.reason)
            print(f"the next unusual volume on {args.stream} will be accepted once")
        elif args.command == "budget":
            print(json.dumps(budget_status(policy, store, now()[:7]), indent=2))
        elif args.command == "history":
            for item in store.runs(policy.connection)[-20:]:
                print(_summary(item))
        elif args.command == "verify":
            ok, message = store.verify_audit()
            print(message)
            return 0 if ok else 1
        else:
            Server(policy, store, args.max_calls).serve()
        return 0
    except (PolicyError, StoreError, ValueError, KeyError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
