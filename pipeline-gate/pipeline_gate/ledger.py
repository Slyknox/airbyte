"""What the receipt log says about a connection: which findings still need a person, what has been proposed, how often the gate was wrong,
and whether the last sync can be relied on."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any, Iterator, Optional

from pipeline_gate.store import Store, StoreError


Receipt = dict[str, Any]
Finding = dict[str, Any]

# Findings that a person can declare right. The others mean that data was lost or damaged, or that a limit in the contract was passed.
ACCEPTABLE = ("field_vanished", "volume_drop", "value_shift", "sensitive_data")
# Severities that stop a sync, or would have.
STOPS = ("block", "observe")
MAX_REASON = 500


def last_run(receipts: list[Receipt]) -> Optional[Receipt]:
    return next((r for r in reversed(receipts) if r["kind"] == "run"), None)


def after(receipts: list[Receipt], receipt: Receipt) -> list[Receipt]:
    return receipts[next(i for i, r in enumerate(receipts) if r is receipt) + 1 :]


def destination_result(receipts: list[Receipt], run: Receipt) -> Optional[bool]:
    """Whether the destination finished well, or None if that is not known, or not yet."""
    return next((r["succeeded"] for r in receipts if r["kind"] == "destination" and r["run_id"] == run["run_id"]), None)


def covers(decision: Receipt, stream: str, finding: Finding) -> bool:
    if decision["kind"] != "accept" or decision["stream"] != stream or finding["check"] not in ACCEPTABLE:
        return False
    if finding["check"] == "sensitive_data" or decision.get("check") == "sensitive_data":
        return decision.get("check") == finding["check"] and decision["field"] == finding.get("field")
    if decision.get("rename"):
        return finding["check"] == "field_vanished" and decision["field"] == finding.get("field")
    return decision["field"] in (None, finding.get("field"))


def is_open(finding: Finding, stream: str, later: list[Receipt]) -> bool:
    """Whether a finding of the last sync still waits for a decision, given everything logged after that sync."""
    return finding["severity"] in STOPS and finding["check"] in ACCEPTABLE and not any(covers(r, stream, finding) for r in later)


def open_findings(receipts: list[Receipt]) -> Iterator[tuple[str, Finding]]:
    run = last_run(receipts)
    if run:
        later = after(receipts, run)
        for stream, s in run["streams"].items():
            for finding in s["findings"]:
                if is_open(finding, stream, later):
                    yield stream, finding


def actions(finding: Finding) -> list[str]:
    """The decisions that fit a finding."""
    if finding["check"] == "sensitive_data":
        return ["allow_sensitive_data"]
    return ["accept", *(["rename"] if finding.get("candidates") else [])]


def find(receipts: list[Receipt], stream: str, field: Optional[str], action: str, rename: Optional[str] = None) -> Finding:
    """The open finding that a decision is about. Refuses decisions about anything else."""
    for key, finding in open_findings(receipts):
        if key == stream and finding.get("field") == field and action in actions(finding):
            if action != "rename" or rename in finding["candidates"]:
                return finding
    raise StoreError("there is no open finding that this decision fits")


# Proposals


def open_proposals(receipts: list[Receipt]) -> list[Receipt]:
    """Proposals that nobody has decided on, about findings that are still open."""
    closed = {r["proposal"] for r in receipts if r.get("proposal")}
    waiting = {(stream, f["check"], f.get("field")) for stream, f in open_findings(receipts)}
    found = []
    for index, r in enumerate(receipts):
        if r["kind"] == "proposal" and r["id"] not in closed and (r["stream"], r["check"], r["field"]) in waiting:
            if not any(covers(d, r["stream"], r) for d in receipts[index:]):
                found.append(r)
    return found


def propose(store: Store, stream: str, field: Optional[str], action: str, rename: Optional[str], reason: str, at: str, by: str) -> Receipt:
    """Call with the lock. Logs a suggestion for a person to approve. It changes nothing else."""
    receipts = store.receipts()
    finding = find(receipts, stream, field, action, rename)
    same = (stream, finding["check"], field)
    if any((p["stream"], p["check"], p["field"]) == same for p in open_proposals(receipts)):
        raise StoreError("there already is a proposal about this finding, which waits for a person")
    run = last_run(receipts)
    assert run
    rejected = {r["proposal"] for r in after(receipts, run) if r["kind"] == "proposal_rejected"}
    if any(r["kind"] == "proposal" and r["id"] in rejected and (r["stream"], r["check"], r["field"]) == same for r in receipts):
        raise StoreError("a person has rejected a proposal about this finding; wait for the next sync")
    number = sum(r["kind"] == "proposal" for r in receipts) + 1
    body = {"kind": "proposal", "id": f"proposal-{number}", "at": at, "by": by, "stream": stream, "check": finding["check"], "field": field}
    return store.append_receipt({**body, "action": action, **({"rename": rename} if action == "rename" else {}), "reason": reason})


def reject(store: Store, proposal: str, at: str, by: str) -> None:
    if not any(p["id"] == proposal for p in open_proposals(store.receipts())):
        raise StoreError("this proposal is not open any more")
    store.append_receipt({"kind": "proposal_rejected", "proposal": proposal, "at": at, "by": by})


# How good the checks are


def track_record(receipts: list[Receipt]) -> dict[str, dict[str, int]]:
    """How often each check stopped a sync, or would have, and how often a person then said that the data was right.

    The same problem in consecutive syncs counts once. An accepted one was a false alarm, or a change that nobody had announced.
    """
    raised: Counter[str] = Counter()
    accepted: Counter[str] = Counter()
    active: dict[tuple[str, str, Optional[str]], Finding] = {}
    for r in receipts:
        if r["kind"] == "run":
            found = {
                (stream, f["check"], f.get("field")): f
                for stream, s in r["streams"].items()
                for f in s["findings"]
                if f["severity"] in STOPS and f["check"] != "shared_checkpoint"
            }
            raised.update(check for stream, check, name in found if (stream, check, name) not in active)
            active = found
        elif r["kind"] == "accept" and not r.get("rename"):
            for key in [k for k, f in active.items() if covers(r, k[0], f)]:
                accepted[key[1]] += 1
                del active[key]
    waiting = Counter(check for _, check, _ in active)
    return {check: {"raised": n, "accepted": accepted[check], "open": waiting[check]} for check, n in sorted(raised.items())}


# Whether the last sync can be relied on


def problems(receipts: list[Receipt], max_age_hours: Optional[float] = None, now: Optional[datetime] = None) -> list[str]:
    """Why nothing downstream should use what the last sync loaded. Empty if it can."""
    run = last_run(receipts)
    if run is None:
        return ["there has been no sync"]
    found = []
    if run["verdict"] != "passed":
        found.append("the last sync was blocked" if run["verdict"] == "blocked" else "the destination stopped during the last sync")
    elif run.get("wrapped"):
        succeeded = destination_result(receipts, run)
        if succeeded is None:
            found.append("the destination has not confirmed the last sync")
        elif not succeeded:
            found.append("the destination failed in the last sync")
    if run["source_error"]:
        found.append("the source reported an error")
    for stream, s in run["streams"].items():
        if s.get("would_block"):
            found.append(f"{stream} was loaded in observe mode, but would have been blocked")
        if s["source_status"] not in (None, "COMPLETE") and not run["source_error"]:
            found.append(f"the source did not complete {stream}")
    checked = next((r for r in reversed(receipts) if r["kind"] == "reconcile" and r["run_id"] == run["run_id"]), None)
    if checked and checked["problems"]:
        found.append("the destination does not hold what was delivered")
    if max_age_hours is not None:
        age = (now or datetime.now(timezone.utc)) - datetime.fromisoformat(run["finished_at"])
        if age.total_seconds() > max_age_hours * 3600:
            found.append(f"the last sync finished {age.total_seconds() / 3600:.1f} hours ago, limit {max_age_hours:g}")
    return found
