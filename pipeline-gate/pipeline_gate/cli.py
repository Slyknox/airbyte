"""Command line for pipeline-gate. Diagnostics go to stderr: stdout belongs to the Airbyte protocol."""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Optional

from pipeline_gate import agent, alerts, connector, console, ledger, odcs, vault
from pipeline_gate.accounts import ROLES, AccountError, Accounts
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
        receipt = run_gate(sys.stdout.buffer, args.catalog, store, args.contract, log, learn=not args.no_learn, observe=args.observe)
    _report(receipt)
    log(f"receipt {receipt['hash']}")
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
        code, receipt = deliver(command, store, args.contract, hold=args.hold_run, log=log, learn=not args.no_learn, observe=args.observe)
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
            problem = alerts.deliver(settings, channel, "Test message", "Pipeline Gate can reach you here.", {"event": "test"})
            log(f"{channel}: {problem or 'sent'}")
            failed = failed or problem is not None
    return BLOCKED if failed else OK


def cmd_console(args: argparse.Namespace) -> int:
    server = console.serve(Path(args.state_root), args.port, args.url, args.private_key)
    log(f"the console is at {server.address}")
    if server.accounts.needs_setup():
        log(f"create the first admin account at {server.address}/#link={server.accounts.setup_token}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.server_close()
    return OK


def cmd_create_key(args: argparse.Namespace) -> int:
    root = Path(args.state_root)
    if not root.is_dir():
        raise StoreError(f"{root} is not a directory")
    path = None if args.private_key == "-" else Path(args.private_key)
    name, line = vault.create(root, path, args.replace)
    if path is None:
        print(line, flush=True)
    vault.install(root, line)
    log(f"new quarantined records are now encrypted with key {name}; without the private key nobody can read them, so keep a copy safe")
    for directory in sorted(d for d in root.iterdir() if (d / "quarantine.jsonl").is_file()):
        store = Store(directory)
        try:
            with store.lock():
                store.prepare_quarantine()
        except StoreError as e:
            log(f"earlier records of {directory.name} will be encrypted at the start of its next sync: {e}")
    return OK


def cmd_console_link(args: argparse.Namespace) -> int:
    root = Path(args.state_root)
    if not root.is_dir():
        raise StoreError(f"{root} is not a directory")
    token = Accounts(root).link(args.name, args.role, "command line")
    print(f"{console.address(args.url, args.port)}/#link={token}")
    return OK


def cmd_replay(args: argparse.Namespace) -> int:
    """Re-checks quarantined records against the current contract and prints the ones that now pass."""
    contracts, _ = compile_contract(load_json(args.catalog), load_json(args.contract))
    store = Store(Path(args.state_dir))
    with store.lock():
        remaining, released = [], 0
        for entry in store.read_quarantine():
            contract = contracts.get(entry["stream"])
            entry = vault.unseal(entry, args.private_key)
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
    store = Store(Path(args.state_dir))
    with store.lock():
        what = args.stream + (f".{args.field}" if args.field else "")
        action = "rename" if args.rename_from else "allow_sensitive_data" if args.allow_sensitive else "accept"
        try:
            ledger.find(store.receipts(), args.stream, args.field, action, args.rename_from)
        except StoreError:
            log(f"warning: the last sync has no open finding about {what} that this fits; check the names")
        store.accept(args.stream, args.field, args.reason, now(), "command line", args.allow_sensitive, args.rename_from)
    if args.rename_from:
        log(f"from the next sync, {args.rename_from} is loaded as {what}")
    else:
        log(f"sensitive data is allowed in {what}" if args.allow_sensitive else f"baseline reset for {what}")
    return OK


def cmd_renames(args: argparse.Namespace) -> int:
    store = Store(Path(args.state_dir))
    if args.remove:
        if not args.stream or not args.reason:
            raise StoreError("--remove needs --stream and --reason")
        with store.lock():
            store.undo_rename(args.stream, args.remove, args.reason, now(), "command line")
        log(f"{args.stream}.{args.remove} is no longer renamed")
    for stream, renames in sorted(store.load_renames().items()):
        for new, old in sorted(renames.items()):
            print(f"{stream}: {new} is loaded as {old}")
    return OK


def cmd_proposals(args: argparse.Namespace) -> int:
    """Lists what agents have proposed. A person approves one here with the command it prints, or in the console."""
    store = Store(Path(args.state_dir))
    if args.reject:
        with store.lock():
            ledger.reject(store, args.reject, now(), "command line")
        log(f"{args.reject} rejected")
    for p in ledger.open_proposals(store.receipts()):
        command = ["pipeline-gate", "accept", "--state-dir", args.state_dir, "--stream", p["stream"]]
        command += ["--field", p["field"]] if p["field"] else []
        command += ["--rename-from", p["rename"]] if p["action"] == "rename" else []
        command += ["--allow-sensitive"] if p["action"] == "allow_sensitive_data" else []
        # The reason is an agent's text, so it is shown as one quoted line that cannot pass for anything else.
        print(f"{p['id']} by {p['by']}: {json.dumps(p['reason'])}\n  {shlex.join([*command, '--reason', 'why it is right'])}")
    return OK


def cmd_status(args: argparse.Namespace) -> int:
    """For schedulers: only a good, finished and recent sync gives exit code 0, so that nothing is built on bad data."""
    if args.max_age_hours is not None and not args.max_age_hours > 0:
        raise ContractError("--max-age-hours must be above 0")
    if not Path(args.state_dir).is_dir():
        raise StoreError(f"{args.state_dir} is not a directory")
    problems = ledger.problems(Store(Path(args.state_dir)).receipts(), args.max_age_hours)
    for problem in problems:
        log(problem)
    log("do not use this data" if problems else "the last sync passed")
    return BLOCKED if problems else OK


def cmd_import_contract(args: argparse.Namespace) -> int:
    try:
        text = Path(args.file).read_text()
    except (OSError, ValueError) as e:
        raise ContractError(f"cannot read {args.file}: {e}") from None
    contract, left = odcs.convert(text, load_json(args.catalog))
    for item in left:
        log(f"warning: not enforced: {item}")
    json.dump(contract, sys.stdout, indent=2)
    print()
    return OK


def cmd_mcp(args: argparse.Namespace) -> int:
    agent.serve(Path(args.state_root), args.name, sys.stdin.buffer, sys.stdout.buffer)
    return OK


def cmd_verify(args: argparse.Namespace) -> int:
    store = Store(Path(args.state_dir))
    problem = store.verify_receipts(args.expect)
    log(problem or f"{len(store.receipts())} receipts intact")
    return BLOCKED if problem else OK


def cmd_report(args: argparse.Namespace) -> int:
    everything = Store(Path(args.state_dir)).receipts()
    receipts = [r for r in everything if r["kind"] == "run"]
    totals = {k: sum(s[k] for r in receipts for s in r["streams"].values()) for k in ("received", "delivered", "quarantined", "withheld")}
    verdicts: dict[str, int] = {}
    for r in receipts:
        verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
    observed = [r for r in receipts if r["verdict"] == "passed" and r.get("mode") == "observe"]
    would_block = sum(any(s.get("would_block") for s in r["streams"].values()) for r in observed)
    report = {
        "runs": len(receipts),
        "verdicts": verdicts,
        "observed": {"runs": len(observed), "would_have_been_blocked": would_block},
        "checks": ledger.track_record(everything),
        "records": totals,
        "latest": receipts[-1] if receipts else None,
    }
    json.dump(report, sys.stdout, indent=2)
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
        s.add_argument("--observe", action="store_true", help="deliver everything, and only report what would have been held back")
    w.add_argument("--hold-run", action="store_true", help="do not start the destination until the whole sync has passed")
    w.add_argument("--alerts", help="JSON file that says where to send alerts")
    w.add_argument("command", nargs=argparse.REMAINDER, metavar="-- COMMAND")
    r.add_argument("--private-key", type=Path, help="file with the private key, if records are encrypted")
    r.add_argument("--commit", action="store_true", help="remove the printed records from quarantine")
    c = add("reconcile", cmd_reconcile, "compare the last run with destination row counts")
    c.add_argument("--counts", required=True, help='JSON file: {"stream": rows landed by the last run}')
    a = add("accept", cmd_accept, "accept a flagged change as the new normal")
    a.add_argument("--stream", required=True)
    a.add_argument("--field")
    a.add_argument("--reason", required=True)
    how = a.add_mutually_exclusive_group()
    how.add_argument("--rename-from", metavar="NEW", help="the values now arrive in the field NEW; load them as --field")
    how.add_argument("--allow-sensitive", action="store_true", help="the field may hold card numbers, social security numbers or keys")
    n = add("renames", cmd_renames, "list the renames that are in effect, or undo one")
    n.add_argument("--remove", metavar="NEW", help="stop renaming the field NEW")
    n.add_argument("--stream")
    n.add_argument("--reason")
    o = add("proposals", cmd_proposals, "list what agents have proposed, or reject a proposal")
    o.add_argument("--reject", metavar="ID")
    u = add("status", cmd_status, "exit with 0 only if the last sync can be used, for schedulers")
    u.add_argument("--max-age-hours", type=float, help="also fail if the last sync is older than this")
    v = add("verify", cmd_verify, "check the receipt chain for alteration")
    v.add_argument("--expect", action="append", default=[], metavar="HASH", help="a receipt hash from a sync's log, which must be there")
    add("report", cmd_report, "summarise all runs as JSON")
    c = sub.add_parser("console", help="show every connection in a web page on this machine")
    c.set_defaults(fn=cmd_console)
    c.add_argument("--state-root", required=True, help="directory that holds the state directories of all connections")
    c.add_argument("--port", type=int, default=8700)
    c.add_argument("--url", help="https address at which a proxy serves the console, to open it to other machines")
    c.add_argument("--private-key", type=Path, help="file with the private key, to open encrypted records")
    e = sub.add_parser("create-key", help="encrypt quarantined records from now on, and those already there")
    e.set_defaults(fn=cmd_create_key)
    e.add_argument("--state-root", required=True)
    e.add_argument("--private-key", required=True, help="file to save the private key in, or - to print it")
    e.add_argument("--replace", action="store_true", help="use a new key for new records; the old private key stays needed for old ones")
    k = sub.add_parser("console-link", help="print a link with which a person sets a password for the console")
    k.set_defaults(fn=cmd_console_link)
    k.add_argument("--state-root", required=True)
    k.add_argument("--name", required=True, help="an existing person, or a new one")
    k.add_argument("--role", choices=ROLES, help="viewer for a new person, unchanged for an existing one")
    k.add_argument("--port", type=int, default=8700)
    k.add_argument("--url")
    i = sub.add_parser("import-contract", help="turn an Open Data Contract Standard file into a contract for the gate")
    i.set_defaults(fn=cmd_import_contract)
    i.add_argument("file")
    i.add_argument("--catalog", required=True, help="configured catalog")
    m = sub.add_parser("mcp", help="let an AI agent look into blocked syncs and propose decisions, over stdin and stdout")
    m.set_defaults(fn=cmd_mcp)
    m.add_argument("--state-root", required=True, help="directory that holds the state directories of all connections")
    m.add_argument("--name", default="AI", help="name of the agent, for the log")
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
    except (ContractError, StoreError, AccountError, vault.KeyProblem) as e:
        log(f"error: {e}")
        return USAGE
