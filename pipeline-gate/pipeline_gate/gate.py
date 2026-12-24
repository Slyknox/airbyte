"""The gate itself.

Invariant: a checkpoint is forwarded only after every record behind it has been either forwarded or durably quarantined.
A checkpoint that fails is withheld, so the source re-reads that data on the next run and nothing is skipped.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import tempfile
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import IO, Any, Iterable, Optional

from pipeline_gate import signals
from pipeline_gate.contract import Budget, StreamContract, stream_key
from pipeline_gate.store import HISTORY_LIMIT, Store, expected_fill, volume_floor


SPOOL_BYTES = 32 * 1024 * 1024
MAX_FINDINGS = 25
# Travels with a checkpoint through the destination, which must echo properties it does not know (Airbyte depends on that too).
QUARANTINED = "pipeline_gate_quarantined"


class DownstreamClosed(RuntimeError):
    """The destination stopped reading."""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def discount(line: bytes, quarantined: int) -> bytes:
    """Destinations count records against sourceStats and fail on a difference, so they must be told what they will be sent."""
    message = json.loads(line)
    state = message["state"]
    state["sourceStats"]["recordCount"] -= quarantined
    state[QUARANTINED] = quarantined
    return json.dumps(message).encode() + b"\n"


def restore(line: bytes) -> bytes:
    """Undoes `discount` on an acknowledged checkpoint and reports the difference in the field Airbyte has for it."""
    if QUARANTINED.encode() not in line:
        return line
    message = json.loads(line)
    state = message["state"]
    quarantined = state.pop(QUARANTINED)
    source = state["sourceStats"]
    landed = state.setdefault("destinationStats", {})
    landed.setdefault("recordCount", source["recordCount"])
    landed["rejectedRecordCount"] = landed.get("rejectedRecordCount", 0) + quarantined
    source["recordCount"] += quarantined
    return json.dumps(message).encode() + b"\n"


# Numbers are carried through a rename as marked text, because reading them as floats could change their last digits.
_MARK = secrets.token_hex(8)
_MARKED = re.compile(rf'"{_MARK}([^"]*)"'.encode())


def rename_field(line: bytes, new: str, old: str) -> bytes:
    """The same record with a field under its old name. An empty field that already has the old name makes way."""
    message = json.loads(line, parse_float=lambda text: _MARK + text)
    data = message["record"]["data"]
    message["record"]["data"] = {old if k == new else k: v for k, v in data.items() if k != old}
    return _MARKED.sub(rb"\1", json.dumps(message).encode()) + b"\n"


def _json_type(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    return {str: "string", dict: "object", list: "array"}.get(type(value), "null")


class Batch:
    """Records received since the last checkpoint of one stream."""

    def __init__(self) -> None:
        self.received = 0
        self.valid = 0
        self.bytes = 0
        self.filled: Counter[str] = Counter()
        self.unknown: Counter[tuple[str, str]] = Counter()
        self.errors: Counter[str] = Counter()
        self.quarantine: list[dict[str, Any]] = []
        self.lines: IO[bytes] = tempfile.SpooledTemporaryFile(max_size=SPOOL_BYTES)


@dataclass
class StreamRun:
    contract: StreamContract
    history: list[dict[str, Any]]
    batch: Batch = field(default_factory=Batch)
    received: int = 0
    delivered: int = 0
    quarantined: int = 0
    withheld: int = 0
    checkpoints_released: int = 0
    checkpoints_withheld: int = 0
    seen: int = 0
    filled: Counter = field(default_factory=Counter)
    unknown: Counter = field(default_factory=Counter)
    lowest_fill: dict[str, float] = field(default_factory=dict)
    blocked: bool = False
    would_block: bool = False
    bytes: int = 0
    renames: dict[str, str] = field(default_factory=dict)
    renamed: Counter = field(default_factory=Counter)
    sensitive: signals.Sensitive = field(default_factory=signals.Sensitive)
    known_sensitive: dict[str, list[str]] = field(default_factory=dict)
    scale: signals.Scale = field(default_factory=lambda: signals.Scale(()))
    on_duplicate: str = "ignore"
    keys: set = field(default_factory=set)
    repeated: int = 0
    status: Optional[str] = None
    findings: list[dict[str, Any]] = field(default_factory=list)
    digest: Any = field(default_factory=hashlib.sha256)

    def replaces(self) -> bool:
        return self.contract.sync_mode.startswith("overwrite")

    def note(self, severity: str, check: str, detail: str, name: Optional[str] = None, **more: Any) -> None:
        entry = {"severity": severity, "check": check, "detail": detail, **({"field": name} if name else {}), **more}
        if entry not in self.findings and len(self.findings) < MAX_FINDINGS:
            self.findings.append(entry)


class Gate:
    def __init__(
        self,
        contracts: dict[str, StreamContract],
        store: Store,
        sink: IO[bytes],
        learn: bool = True,
        durable: bool = True,
        budget: Optional[Budget] = None,
        observe: bool = False,
        held: bool = False,
        wrapped: bool = False,
    ) -> None:
        """With `observe`, everything is delivered as it came, and findings only say what would have been done. With `held`, the sink is
        not the destination yet, and reaches it only if the whole sync passes. With `wrapped`, the caller records how the destination ended."""
        self.store = store
        self.sink = sink
        self.learn = learn
        self.durable = durable
        self.baseline = store.load_baseline()
        self.observe = observe
        self.held = held
        self.wrapped = wrapped
        self.streams = {k: StreamRun(c, self.baseline.get(k, [])) for k, c in contracts.items()}
        for key, renames in store.load_renames().items():
            if key in self.streams:
                run, known = self.streams[key], contracts[key].known
                # Once the catalog has the new name, or has lost the old one, the rename has served its purpose.
                run.renames = {new: old for new, old in renames.items() if old in known and new not in known}
        for run in self.streams.values():
            policy = run.contract.policy
            run.known_sensitive = signals.known_sensitive(run.history)
            if policy["on_value_shift"] != "ignore":
                run.scale = signals.Scale(run.contract.numeric)
            if run.contract.primary_key:
                action = policy["on_duplicate_key"]
                run.on_duplicate = action if action != "auto" else "warn" if run.replaces() else "ignore"
        self.keys = signals.Keys()
        self.budget = budget
        self.over_budget = False
        self.accepted = [0, 0]  # Records and bytes of this sync that count towards the budget.
        self.run_id = uuid.uuid4().hex
        self.started_at = now()
        self.earlier = store.delivered_in(self.started_at[:7]) if budget else (0, 0)
        self.quarantine_size = store.quarantine_size()
        self.seconds = {"source": 0.0, "destination": 0.0, "total": 0.0}
        self.unparsed = 0
        self.unknown_streams: Counter[str] = Counter()
        self.source_error = False
        self.uses_status = False

    # Message loop

    def run(self, lines: Iterable[bytes]) -> dict[str, Any]:
        clock = time.perf_counter
        start = clock()
        iterator = iter(lines)
        try:
            while True:
                before = clock()
                line = next(iterator, None)
                self.seconds["source"] += clock() - before
                if line is None:
                    break
                self._handle(line)
            self._finish()
            self._send(b"", flush=True)
            verdict = "blocked" if any(s.blocked for s in self.streams.values()) else "passed"
        except DownstreamClosed:
            verdict = "destination_failed"
        self.seconds["total"] = clock() - start
        return self._seal(verdict)

    def _handle(self, line: bytes) -> None:
        if not line.strip():
            return
        if not line.endswith(b"\n"):
            line += b"\n"
        try:
            message = json.loads(line)
            kind = message["type"]
        except (ValueError, KeyError, TypeError) as e:
            self.unparsed += 1
            # Connectors print stray text to stdout, which is harmless. Broken JSON may have been a record, and there is
            # no telling whose, so no later checkpoint can be trusted.
            if isinstance(e, ValueError) and line.lstrip().startswith(b"{"):
                for run in self.streams.values():
                    self._block(run, "damaged_message", "the source emitted a message that is not valid JSON")
            if self.observe:
                self._send(line)
            return
        if kind == "RECORD":
            self._record(line, message.get("record") or {})
        elif kind == "STATE":
            self._state(line, message.get("state") or {})
        elif kind == "TRACE":
            self._trace(line, message)
        else:
            self._send(line)

    def _record(self, line: bytes, record: dict[str, Any]) -> None:
        key = stream_key(record.get("stream", ""), record.get("namespace"))
        run = self.streams.get(key)
        if run is None:
            self.unknown_streams[key] += 1
            if self.observe:
                self._send(line)
            return
        run.received += 1
        if run.blocked:
            run.withheld += 1
            return
        batch, contract = run.batch, run.contract
        batch.received += 1
        data = record.get("data")
        if run.renames and isinstance(data, dict):
            for new, old in run.renames.items():
                if new in data and data.get(old) is None:
                    data = {old if k == new else k: v for k, v in data.items() if k != old}
                    run.renamed[new] += 1
                    if not self.observe:
                        line = rename_field(line, new, old)
        error = contract.validate(data)
        if isinstance(data, dict):
            if contract.policy["on_sensitive_data"] != "ignore":
                run.sensitive.look(line, data)
            run.scale.add(run.received, data)
            if run.on_duplicate != "ignore" and error is None:
                if not self.keys.is_new(run.keys, tuple(data[k] for k in contract.primary_key)):
                    run.repeated += 1
            batch.filled.update(k for k, v in data.items() if v is not None and k in contract.known)
            if contract.known and not contract.known.issuperset(data):
                extra = [k for k in data if k not in contract.known]
                batch.unknown.update((k, _json_type(data[k])) for k in extra)
                if error is None and contract.policy["on_unknown_field"] == "quarantine":
                    error = f"{extra[0]}: field is not in the catalog"
        if error is not None:
            batch.errors[error] += 1
        if error is None or self.observe:
            batch.valid += 1
            batch.bytes += len(line)
            batch.lines.write(line)
            if self.budget:
                self._charge(len(line))
        else:
            batch.quarantine.append(
                {"run_id": self.run_id, "at": now(), "stream": key, "error": error, "message": line.decode().rstrip("\n")}
            )

    def _charge(self, size: int) -> None:
        assert self.budget
        self.accepted[0] += 1
        self.accepted[1] += size
        if self.over_budget:
            return
        problem = self.budget.exceeded(*self.accepted, *self.earlier)
        if problem:
            self.over_budget = True
            for run in self.streams.values():
                self._block(run, "budget", problem)

    def _state(self, line: bytes, state: dict[str, Any]) -> None:
        descriptor = (state.get("stream") or {}).get("stream_descriptor")
        # Connectors send "type"; the published protocol schema calls it "state_type".
        if (state.get("type") or state.get("state_type")) == "STREAM" and descriptor:
            run = self.streams.get(stream_key(descriptor["name"], descriptor.get("namespace")))
            if run is None:
                if self.observe:
                    self._send(line)
                return
            covered = [run]
        else:
            # GLOBAL and LEGACY checkpoints cover every stream, so one bad stream holds all of them.
            covered = list(self.streams.values())

        claimed = (state.get("sourceStats") or {}).get("recordCount")
        actual = sum(r.batch.received for r in covered)
        already_blocked = any(r.blocked for r in covered)
        if claimed is not None and not already_blocked and int(claimed) != actual:
            for run in covered:
                self._block(run, "source_count", f"source reported {int(claimed)} records for this checkpoint, {actual} arrived")

        for run in covered:
            self._judge(run)
        if any(r.blocked for r in covered):
            for run in covered:
                if not run.blocked:
                    self._block(run, "shared_checkpoint", "another stream under the same checkpoint was blocked")
                run.checkpoints_withheld += 1
            return
        quarantined = sum(r.batch.received - r.batch.valid for r in covered)
        for run in covered:
            self._release(run)
        self._send(discount(line, quarantined) if quarantined and claimed is not None else line, flush=True)
        for run in covered:
            run.checkpoints_released += 1

    def _trace(self, line: bytes, message: dict[str, Any]) -> None:
        trace = message.get("trace") or {}
        if trace.get("type") == "ERROR":
            self.source_error = True
        status = trace.get("stream_status")
        if trace.get("type") != "STREAM_STATUS" or not status:
            self._send(line)
            return
        self.uses_status = True
        descriptor = status.get("stream_descriptor") or {}
        run = self.streams.get(stream_key(descriptor.get("name", ""), descriptor.get("namespace")))
        if run is None:
            if self.observe:
                self._send(line)
            return
        run.status = status.get("status")
        if run.status == "COMPLETE":
            self._judge(run)
            self._judge_run(run)
            if run.blocked:
                # COMPLETE is what tells a destination it may swap an overwrite table in.
                status["status"] = "INCOMPLETE"
                self._send(json.dumps(message).encode() + b"\n", flush=True)
                return
            self._release(run)
        self._send(line, flush=True)

    def _finish(self) -> None:
        for run in self.streams.values():
            self._judge(run)
            if run.status is None and not self.uses_status and not self.source_error:
                self._judge_run(run)
            self._release(run)

    # Judgement

    def _judge(self, run: StreamRun) -> None:
        batch, policy = run.batch, run.contract.policy
        if run.blocked or not batch.received:
            return
        invalid = sum(batch.errors.values())
        for error, count in batch.errors.most_common(5):
            run.note("observe" if self.observe else "quarantine", "record", f"{error} ({count} records)")
        for (name, kind), count in batch.unknown.items():
            if policy["on_unknown_field"] == "block":
                self._block(run, "unknown_field", f"{name} ({kind}) is not in the catalog", name)
            elif policy["on_unknown_field"] == "warn":
                run.note("warn", "unknown_field", f"{name} ({kind}) is not in the catalog, so destinations will drop it", name)
        self._judge_signals(run)
        if run.blocked:
            return
        if invalid and not self.durable and not self.observe:
            self._block(run, "quarantine_unavailable", f"{invalid} invalid records, and there is no durable place to quarantine them")
            return
        if batch.received >= policy["min_records"]:
            rate = invalid / batch.received
            if rate > policy["max_invalid_rate"]:
                self._block(run, "invalid_rate", f"{invalid} of {batch.received} records invalid, limit {policy['max_invalid_rate']:.0%}")
            if batch.received:
                self._judge_fill(run, "lowest_fill", batch.received, batch.filled, batch.unknown)
                for name in run.contract.fields:
                    run.lowest_fill[name] = min(run.lowest_fill.get(name, 1.0), batch.filled[name] / batch.received)

    def _judge_signals(self, run: StreamRun) -> None:
        policy = run.contract.policy
        for name, kind, _ in run.sensitive.confirmed():
            if kind not in run.known_sensitive.get(name, []):
                # Without a count, because it is found again at every checkpoint.
                self._act(run, policy["on_sensitive_data"], "sensitive_data", f"{name} contains {kind}", name)
        if run.repeated and run.on_duplicate == "block":
            self._block(run, "duplicate_key", "the same primary key arrived more than once")

    def _act(self, run: StreamRun, action: str, check: str, detail: str, name: Optional[str] = None) -> None:
        """`auto` blocks where bad data would replace good data, and warns elsewhere."""
        if action == "block" or (action == "auto" and run.replaces()):
            self._block(run, check, detail, name)
        elif action != "ignore":
            run.note("warn", check, detail, name)

    def _judge_fill(self, run: StreamRun, measure: str, total: int, filled: Counter, unknown: Counter) -> None:
        """Compares one checkpoint with the emptiest normal checkpoint, or a whole run with the normal run."""
        for name in run.contract.fields:
            usual = expected_fill(run.history, measure, name)
            if usual is None:
                continue
            rate = filled[name] / total
            if usual - rate >= run.contract.policy["max_fill_drop"] and usual > rate:
                detail = f"{name} is populated in {rate:.0%} of records, usually {usual:.0%}"
                candidates = sorted({k for (k, _), n in unknown.items() if n / total >= usual - rate})
                if candidates:
                    detail += f"; possibly renamed to {' or '.join(candidates)}"
                self._block(run, "field_vanished", detail, name, **({"candidates": candidates} if candidates else {}))

    def _judge_run(self, run: StreamRun) -> None:
        """Checks that need the whole stream: volume, and fill rates when every checkpoint was too small to judge."""
        if run.blocked:
            return
        policy = run.contract.policy
        total = run.seen + run.batch.received
        if total >= policy["min_records"]:
            self._judge_fill(run, "fill", total, run.filled + run.batch.filled, run.unknown + run.batch.unknown)
        if run.repeated and run.on_duplicate == "warn" and not run.blocked:
            run.note("warn", "duplicate_key", f"{run.repeated} of {total} records repeat a primary key")
        for name, size in run.scale.medians(policy["min_records"]).items():
            ratio = signals.scale_shift(run.history, name, size, policy["max_value_shift"])
            if ratio:
                self._act(run, policy["on_value_shift"], "value_shift", f"{name} is {signals.times(ratio)} than usual", name)
        floor = volume_floor(run.history)
        if floor is not None and total < floor and not run.blocked:
            self._act(run, policy["on_volume_drop"], "volume_drop", f"{run.received} records, expected at least {floor:.0f}")

    def _block(self, run: StreamRun, check: str, detail: str, name: Optional[str] = None, **more: Any) -> None:
        if self.observe:
            run.note("observe", check, detail, name, **more)
            run.would_block = True
            return
        run.note("block", check, detail, name, **more)
        if not run.blocked:
            run.blocked = True
            run.withheld += run.batch.received
            self.accepted[0] -= run.batch.valid
            self.accepted[1] -= run.batch.bytes
            run.batch = Batch()

    # Output

    def _release(self, run: StreamRun) -> None:
        batch = run.batch
        if run.blocked or not batch.received:
            return
        # Quarantine reaches disk before anything that could let the source move past these records.
        self.store.append_quarantine(batch.quarantine)
        batch.lines.seek(0)
        for line in batch.lines:
            self._send(line)
            run.digest.update(line)
        batch.lines.close()
        run.delivered += batch.valid
        run.bytes += batch.bytes
        run.quarantined += batch.received - batch.valid
        run.seen += batch.received
        run.filled.update(batch.filled)
        run.unknown.update(batch.unknown)
        run.batch = Batch()

    def _send(self, line: bytes, flush: bool = False) -> None:
        before = time.perf_counter()
        try:
            self.sink.write(line)
            if flush:
                self.sink.flush()
        except (BrokenPipeError, ConnectionResetError) as e:
            raise DownstreamClosed() from e
        finally:
            self.seconds["destination"] += time.perf_counter() - before

    # Receipt and learning

    def _seal(self, verdict: str) -> dict[str, Any]:
        streams = {}
        if self.held and verdict == "blocked":
            # What was let through never left this machine, and the source sends all of it again.
            self.store.rewind_quarantine(self.quarantine_size)
            for run in self.streams.values():
                run.withheld += run.delivered + run.quarantined
                run.checkpoints_withheld += run.checkpoints_released
                run.delivered = run.quarantined = run.bytes = run.checkpoints_released = 0
                run.digest = hashlib.sha256()
        for key, run in self.streams.items():
            if verdict == "destination_failed":
                run.withheld = run.received - run.delivered - run.quarantined
            if run.received != run.delivered + run.quarantined + run.withheld:
                raise AssertionError(f"{key}: record accounting does not balance")
            streams[key] = {
                "sync_mode": run.contract.sync_mode,
                "received": run.received,
                "delivered": run.delivered,
                "quarantined": run.quarantined,
                "withheld": run.withheld,
                "checkpoints_released": run.checkpoints_released,
                "checkpoints_withheld": run.checkpoints_withheld,
                "source_status": run.status,
                "blocked": run.blocked,
                "bytes": run.bytes,
                **({"would_block": True} if run.would_block else {}),
                **({"renamed": {f"{new} to {run.renames[new]}": n for new, n in run.renamed.items()}} if run.renamed else {}),
                "delivered_sha256": run.digest.hexdigest(),
                "findings": run.findings,
            }
        if verdict == "passed" and self.learn and not self.source_error:
            self._learn()
        own = max(0.0, self.seconds["total"] - self.seconds["source"] - self.seconds["destination"])
        waits = {"source": self.seconds["source"], "gate": own, "destination": self.seconds["destination"]}
        return self.store.append_receipt(
            {
                "kind": "run",
                "run_id": self.run_id,
                "started_at": self.started_at,
                "finished_at": now(),
                "verdict": verdict,
                "mode": "observe" if self.observe else "enforce",
                **({"wrapped": True} if self.wrapped else {}),
                "source_error": self.source_error,
                "unparsed_lines": self.unparsed,
                "unknown_streams": dict(self.unknown_streams),
                "seconds": {k: round(v, 3) for k, v in waits.items()},
                "bottleneck": max(waits, key=waits.__getitem__),
                "streams": streams,
            }
        )

    def _learn(self) -> None:
        for key, run in self.streams.items():
            if run.would_block or (self.uses_status and run.status != "COMPLETE"):
                continue
            entry: dict[str, Any] = {"records": run.seen}
            if run.seen >= run.contract.policy["min_records"]:
                entry["fill"] = {name: round(run.filled[name] / run.seen, 4) for name in run.contract.fields}
            if run.lowest_fill:
                entry["lowest_fill"] = {name: round(rate, 4) for name, rate in run.lowest_fill.items()}
            scale = run.scale.medians(run.contract.policy["min_records"])
            if scale:
                entry["scale"] = scale
            # Everything known so far, not only what this sync held, so that it is not forgotten when old syncs are.
            sensitive = {name: set(kinds) for name, kinds in run.known_sensitive.items()}
            for name, kind, _ in run.sensitive.confirmed():
                sensitive.setdefault(name, set()).add(kind)
            if sensitive:
                entry["sensitive"] = {name: sorted(kinds) for name, kinds in sensitive.items()}
            self.baseline[key] = [*self.baseline.get(key, []), entry][-HISTORY_LIMIT:]
        self.store.save_baseline(self.baseline)
