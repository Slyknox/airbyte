"""Command line for pipeline-gate. Diagnostics go to stderr: stdout belongs to the Airbyte protocol."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

from pipeline_gate import alerts, connector
from pipeline_gate.contract import ContractError, compile_contract
from pipeline_gate.gate import now
from pipeline_gate.runner import BLOCKED, OK, USAGE, deliver, exit_code, load_json, run_env, run_gate, summary
from pipeline_gate.store import Store, StoreError


def log(text: str) -> None:
    print(f"pipeline-gate: {text}", file=sys.stderr)


def _report(receipt: dict[str, Any]) -> None:
    for line in summary(receipt):
        log(line)


def cmd_filter(args: argparse.Namespace) -> int:
    store = Store(Path(args.state_dir))
    with store.lock():
        receipt = run_gate(sys.stdout.buffer, args.catalog, store, args.contract, log, learn=not args.no_learn)
    _report(receipt)
    return exit_code(receipt)


def cmd_wrap(args: argparse.Namespace) -> int:
    """Stands in for a destination: runs it unchanged except that `write` input passes through the gate first."""
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        raise ContractError("wrap needs a destination command after --")
    if "write" not in command:
        return subprocess.run(command, check=False, env=run_env()).returncode
    store = Store(Path(args.state_dir))
    with store.lock():
        code, receipt = deliver(command, store, args.contract, hold=args.hold_run, log=log, learn=not args.no_learn)
        _report(receipt)
        if args.alerts and code in (OK, BLOCKED):
            try:
                settings = alerts.load(Path(args.alerts))
                name = store.directory.absolute().name
                for problem in alerts.notify(settings, store, receipt, settings["names"].get(name, name), []):
                    log(f"warning: {problem}")
            except (ContractError, OSError) as e:
                log(f"warning: no alerts were sent: {e}")
    return code


def cmd_test_alerts(args: argparse.Namespace) -> int:
    settings = alerts.load(Path(args.alerts))
    failed = False
    for channel in alerts.CHANNELS:
        if channel in settings:
            problem = alerts.deliver(settings, channel, "Test message", "Pipeline Gate can reach you here.")
            log(f"{channel}: {problem or 'sent'}")
            failed = failed or problem is not None
    return BLOCKED if failed else OK


def cmd_replay(args: argparse.Namespace) -> int:
    """Re-checks quarantined records against the current contract and prints the ones that now pass."""
    contracts, _ = compile_contract(load_json(args.catalog), load_json(args.contract))
    store = Store(Path(args.state_dir))
    with store.lock():
        remaining, released = [], 0
        for entry in store.read_quarantine():
            contract = contracts.get(entry["stream"])
            message = json.loads(entry["message"])
            error = contract.validate(message["record"].get("data")) if contract else "stream is not in the catalog"
            if error:
                remaining.append({**entry, "error": error})
            else:
                sys.stdout.write(entry["message"] + "\n")
                released += 1
        sys.stdout.flush()
        if args.commit:
            store.replace_quarantine(remaining)
        log(f"{released} released, {len(remaining)} still invalid" + ("" if args.commit else "; quarantine unchanged (use --commit)"))
    return OK


def cmd_reconcile(args: argparse.Namespace) -> int:
    """Compares what the gate delivered with what the destination holds. A destination can report success and still lose rows."""
    counts = load_json(args.counts)
    if not isinstance(counts, dict) or not all(isinstance(v, int) and not isinstance(v, bool) for v in counts.values()):
        raise ContractError("counts must be a JSON object of stream name to integer row count")
    store = Store(Path(args.state_dir))
    with store.lock():
        run = next((r for r in reversed(store.receipts()) if r["kind"] == "run"), None)
        if run is None:
            raise StoreError("there is no run to reconcile")
        problems = []
        for key, s in run["streams"].items():
            if key not in counts:
                problems.append(f"{key}: no destination count supplied")
                continue
            landed, sent = counts[key], s["delivered"]
            # Deduplication legitimately lands fewer rows than were sent, but never none.
            bad = landed > sent or (sent > 0 and landed == 0) if s["sync_mode"].endswith("dedup") else landed != sent
            if bad:
                problems.append(f"{key}: delivered {sent}, destination has {landed}")
        store.append_receipt({"kind": "reconcile", "at": now(), "run_id": run["run_id"], "counts": counts, "problems": problems})
    for problem in problems:
        log(problem)
    log("reconcile failed" if problems else "destination matches what was delivered")
    return BLOCKED if problems else OK


def cmd_accept(args: argparse.Namespace) -> int:
    """Records a human decision that a flagged change is legitimate, and relearns from there."""
    store = Store(Path(args.state_dir))
    with store.lock():
        baseline = store.load_baseline()
        if args.stream not in baseline:
            raise StoreError(f"nothing has been learned about {args.stream}")
        if args.field:
            for run in baseline[args.stream]:
                for measure in ("fill", "lowest_fill"):
                    run.get(measure, {}).pop(args.field, None)
        else:
            del baseline[args.stream]
        store.append_receipt({"kind": "accept", "at": now(), "stream": args.stream, "field": args.field, "reason": args.reason})
        store.save_baseline(baseline)
    log(f"baseline reset for {args.stream}" + (f".{args.field}" if args.field else ""))
    return OK


def cmd_verify(args: argparse.Namespace) -> int:
    store = Store(Path(args.state_dir))
    problem = store.verify_receipts()
    log(problem or f"{len(store.receipts())} receipts intact")
    return BLOCKED if problem else OK


def cmd_report(args: argparse.Namespace) -> int:
    receipts = [r for r in Store(Path(args.state_dir)).receipts() if r["kind"] == "run"]
    totals = {k: sum(s[k] for r in receipts for s in r["streams"].values()) for k in ("received", "delivered", "quarantined", "withheld")}
    verdicts: dict[str, int] = {}
    for r in receipts:
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
    json.dump(
        {"runs": len(receipts), "verdicts": verdicts, "records": totals, "latest": receipts[-1] if receipts else None}, sys.stdout, indent=2
    )
    print()
    return OK


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pipeline-gate", description=__import__("pipeline_gate").__doc__)
    sub = p.add_subparsers(required=True)

    def add(name: str, fn: Any, help_text: str) -> argparse.ArgumentParser:
        s = sub.add_parser(name, help=help_text)
        s.set_defaults(fn=fn)
        s.add_argument("--state-dir", required=True, help="directory for the baseline, quarantine and receipts of one connection")
        return s

    f = add("filter", cmd_filter, "read a source on stdin and write the gated stream to stdout")
    w = add("wrap", cmd_wrap, "run a destination command behind the gate")
    r = add("replay", cmd_replay, "print quarantined records that pass the current contract")
    for s in (f, r):
        s.add_argument("--catalog", required=True, help="configured catalog")
    for s in (f, w, r):
        s.add_argument("--contract", help="optional contract JSON")
    for s in (f, w):
        s.add_argument("--no-learn", action="store_true", help="do not add this run to the baseline (use for backfills)")
    w.add_argument("--hold-run", action="store_true", help="do not start the destination until the whole sync has passed")
    w.add_argument("--alerts", help="JSON file that says where to send alerts")
    w.add_argument("command", nargs=argparse.REMAINDER, metavar="-- COMMAND")
    r.add_argument("--commit", action="store_true", help="remove the printed records from quarantine")
    c = add("reconcile", cmd_reconcile, "compare the last run with destination row counts")
    c.add_argument("--counts", required=True, help='JSON file: {"stream": rows landed by the last run}')
    a = add("accept", cmd_accept, "accept a flagged change as the new normal")
    a.add_argument("--stream", required=True)
    a.add_argument("--field")
    a.add_argument("--reason", required=True)
    add("verify", cmd_verify, "check the receipt chain for alteration")
    add("report", cmd_report, "summarise all runs as JSON")
    t = sub.add_parser("test-alerts", help="send a test message to every channel in an alerts file")
    t.set_defaults(fn=cmd_test_alerts)
    t.add_argument("--alerts", required=True)
    return p


def main(argv: Optional[list[str]] = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["connector"]:
        # Everything after this belongs to the destination, so argparse must not see it.
        return connector.main(argv[1:])
    args = parser().parse_args(argv)
    try:
        return args.fn(args)
    except (ContractError, StoreError) as e:
        log(f"error: {e}")
        return USAGE
