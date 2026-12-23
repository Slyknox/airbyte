"""The guard itself: reads Airbyte-protocol messages, decides what may pass, and returns a verdict.

The promise it keeps: a destination never receives a checkpoint or a "stream complete" signal for a
stream that failed its checks, so the next run starts again from the last good checkpoint.

What a destination does with an incomplete stream is its own choice. Some drop the old table before
they read any input; only `run --staged`, which checks everything before starting the destination,
protects those.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import statistics
import uuid
from collections import Counter
from collections.abc import Iterable, Iterator
from datetime import datetime, timezone
from typing import Any

from .contract import check_record, stream_key, widen
from .policy import Policy
from .store import Store, now


HISTORY = 10  # passed runs that form the volume baseline


class Halt(Exception):
    """A limit was hit; stop reading the source."""


class StreamStats:
    def __init__(self) -> None:
        self.records = 0
        self.quarantined = 0
        self.seen: set[str] = set()
        self.problems: Counter[tuple[str, str]] = Counter()
        self.failures: list[str] = []
        self.warnings: list[str] = []
        self.learned: dict[str, list[str]] = {}
        self.complete = False
        self.closed = False
        self.started = False
        self.unreleased = 0  # records forwarded since the last checkpoint we released


class Guard:
    def __init__(self, policy: Policy, store: Store, expected_streams: list[str] | None = None, privacy_key: bytes | None = None) -> None:
        if "hash" in policy.privacy.values() and not privacy_key:
            raise ValueError("a privacy key is required to hash fields: set PIPELINE_GUARD_PRIVACY_KEY")
        self.policy, self.store = policy, store
        self.privacy_key = privacy_key or b""
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S-") + uuid.uuid4().hex[:8]
        self.started = now()
        self.contracts = store.contracts(policy.connection)
        self.history = store.runs(policy.connection)
        self.streams: dict[str, StreamStats] = {name: StreamStats() for name in expected_streams or []}
        self.records = self.bytes = 0
        self.failures: list[str] = []
        self.held: dict[str, dict[str, Any]] = {}
        self.privacy = {name: self._privacy_rules(name) for name in self.streams}
        self.quarantine_file: Any = None
        month = self.started[:7]
        self.month_records = sum(r["records"] for r in self.history if r["started"].startswith(month))
        self.month_bytes = sum(r["bytes"] for r in self.history if r["started"].startswith(month))

    def _privacy_rules(self, stream: str) -> dict[str, str]:
        rules = {}
        for prefix in ("*.", f"{stream}."):
            rules.update({k[len(prefix) :]: v for k, v in self.policy.privacy.items() if k.startswith(prefix)})
        return rules

    def _stats(self, stream: str) -> StreamStats:
        if stream not in self.streams:
            self.streams[stream] = StreamStats()
            self.privacy[stream] = self._privacy_rules(stream)
        return self.streams[stream]

    # Limits

    def _over_budget(self, records: int, size: int) -> str | None:
        b = self.policy.budget
        if b.max_records_per_run is not None and records > b.max_records_per_run:
            return f"run limit of {b.max_records_per_run:,.0f} records reached"
        if b.max_mb_per_run is not None and size > b.max_mb_per_run * 1_000_000:
            return f"run limit of {b.max_mb_per_run:,.0f} MB reached"
        records, size = records + self.month_records, size + self.month_bytes
        if b.max_records_per_month is not None and records > b.max_records_per_month:
            return f"monthly limit of {b.max_records_per_month:,.0f} records reached"
        if b.max_cost_per_month is not None and b.cost(records, size) > b.max_cost_per_month:
            return f"monthly limit of {b.max_cost_per_month:,.2f} in cost reached"
        return None

    # Records

    def _protect(self, stream: str, data: dict[str, Any]) -> dict[str, Any]:
        rules = self.privacy[stream]
        if not rules:
            return data
        data = dict(data)
        for name, action in rules.items():
            if name not in data:
                continue
            if action == "drop":
                del data[name]
            elif data[name] is None:
                continue
            elif action == "redact":
                data[name] = "[redacted]"
            else:
                value = data[name] if isinstance(data[name], str) else json.dumps(data[name], sort_keys=True)
                data[name] = hmac.new(self.privacy_key, value.encode(), hashlib.sha256).hexdigest()
        return data

    def _record(self, message: dict[str, Any], size: int) -> dict[str, Any] | None:
        record = message["record"]
        stream = stream_key(record["stream"], record.get("namespace"))
        stats = self._stats(stream)
        if stats.closed:
            raise Halt(f"{stream}: the source sent records after saying the stream was finished")
        over = self._over_budget(self.records + 1, self.bytes + size)
        if over:
            raise Halt(over)

        schema, data = self.policy.schema, record["data"]
        contract = self.contracts.get(stream)
        action = "allow"
        if contract is None:
            if schema.on_unknown_stream == "block":
                raise Halt(f"{stream}: no contract exists for this stream")
            widen(stats.learned, data)
        else:
            stats.seen.update(data)
            for kind, name in check_record(contract, data):
                stats.problems[(kind, name)] += 1
                chosen = schema.on_new_field if kind == "new_field" else schema.on_type_change
                if chosen == "block":
                    raise Halt(f"{stream}.{name}: {kind.replace('_', ' ')} is blocked by policy")
                if chosen == "quarantine":
                    action = "quarantine"

        self.records += 1
        self.bytes += size
        stats.records += 1
        protected = self._protect(stream, data)
        if action == "quarantine":
            stats.quarantined += 1
            if self.quarantine_file is None:
                self.quarantine_file = self.store.quarantine(self.policy.connection, self.run_id)
            self.quarantine_file.write(json.dumps({**record, "data": protected}) + "\n")
            return None
        stats.unreleased += 1
        if protected is data:
            return message
        return {**message, "record": {**record, "data": protected}}

    # Checkpoints

    @staticmethod
    def _state_stream(state: dict[str, Any]) -> str | None:
        if state.get("type") != "STREAM":
            return None  # GLOBAL and legacy checkpoints cover every stream
        descriptor = state["stream"]["stream_descriptor"]
        return stream_key(descriptor["name"], descriptor.get("namespace"))

    def _release(self, message: dict[str, Any], stream: str | None) -> dict[str, Any]:
        """Earlier held checkpoints were superseded, so restate how many records this one covers."""
        covered = [self._stats(stream)] if stream else list(self.streams.values())
        if "sourceStats" in message["state"]:
            message = copy.deepcopy(message)
            message["state"]["sourceStats"]["recordCount"] = float(sum(s.unreleased for s in covered))
        for stats in covered:
            stats.unreleased = 0
        return message

    def _state(self, message: dict[str, Any]) -> Iterator[dict[str, Any]]:
        stream = self._state_stream(message["state"])
        stats = self._stats(stream) if stream else None
        if self.policy.state_release == "checkpoint" or (stats and stats.complete):
            affected = [stats] if stats else self.streams.values()
            if not any(s.failures or self._too_many_quarantined(s) for s in affected):
                yield self._release(message, stream)
            return
        self.held[stream or ""] = message

    # Verdicts

    def _too_many_quarantined(self, stats: StreamStats) -> bool:
        return bool(stats.quarantined) and stats.quarantined > stats.records * self.policy.schema.max_quarantine_ratio

    def _judge(self, stream: str) -> bool:
        stats = self.streams[stream]
        schema = self.policy.schema
        for (kind, name), count in sorted(stats.problems.items()):
            stats.warnings.append(f"{name}: {kind.replace('_', ' ')} in {count:,} records")
        if self._too_many_quarantined(stats):
            stats.failures.append(f"{stats.quarantined:,} of {stats.records:,} records broke the contract")

        contract = self.contracts.get(stream)
        if contract and stats.records and schema.on_missing_field != "allow":
            # Only fields that earlier runs delivered count: sources often declare fields they never send.
            delivered = next(
                (set(r["streams"][stream]["fields"]) for r in reversed(self._passed(stream)) if r["streams"][stream]["fields"]), set()
            )
            gone = sorted((delivered & set(contract["fields"])) - stats.seen)
            if gone:
                target = stats.failures if schema.on_missing_field == "block" else stats.warnings
                target.append(f"fields that used to arrive are gone: {', '.join(gone)}")

        counts = [r["streams"][stream]["records"] for r in self._passed(stream)[-HISTORY:]]
        if len(counts) >= self.policy.volume.min_history:
            typical = statistics.median(counts)
            low, high = self.policy.volume.limits(stream)
            problem = None
            if stats.records < typical * low:
                problem = f"{stats.records:,} records, but {typical:,.0f} is typical"
            elif high is not None and stats.records > typical * high:
                problem = f"{stats.records:,} records is far above the typical {typical:,.0f}"
            if problem:
                if self.store.take_override(self.policy.connection, stream):
                    stats.warnings.append(f"{problem}; accepted by a one-time override")
                else:
                    stats.failures.append(problem)
        return not stats.failures

    def _passed(self, stream: str) -> list[dict[str, Any]]:
        return [r for r in self.history if stream in r["streams"] and r["streams"][stream]["passed"]]

    def _status(self, message: dict[str, Any]) -> Iterator[dict[str, Any]]:
        status = message["trace"]["stream_status"]
        descriptor = status["stream_descriptor"]
        stream = stream_key(descriptor["name"], descriptor.get("namespace"))
        stats = self._stats(stream)
        if status["status"] == "INCOMPLETE":
            stats.closed = True
            stats.failures.append("the source reported the stream as incomplete")
            yield message
        elif status["status"] == "COMPLETE" and not stats.closed:
            stats.closed = True
            if self._judge(stream):
                stats.complete = True
                if stream in self.held:
                    yield self._release(self.held.pop(stream), stream)
                yield message
            else:
                self.held.pop(stream, None)
                message = copy.deepcopy(message)
                message["trace"]["stream_status"]["status"] = "INCOMPLETE"
                yield message
        elif status["status"] not in ("COMPLETE", "INCOMPLETE"):
            stats.started = True
            yield message

    # Entry points

    def process(self, lines: Iterable[str]) -> Iterator[str]:
        """Yield the lines that may continue to the destination."""
        try:
            for line in lines:
                line = line.strip()
                if not line:
                    continue
                try:
                    message = json.loads(line)
                    kind = message["type"]
                except (json.JSONDecodeError, KeyError, TypeError):
                    if '"RECORD"' in line or '"STATE"' in line:
                        raise Halt("the source sent a damaged record or checkpoint") from None
                    continue  # connectors sometimes print plain text; destinations cannot read it
                if kind == "RECORD":
                    out = self._record(message, len(line.encode()))
                    if out is message:
                        yield line
                    elif out is not None:
                        yield json.dumps(out)
                elif kind == "STATE":
                    yield from map(json.dumps, self._state(message))
                elif kind == "TRACE" and message["trace"].get("type") == "STREAM_STATUS":
                    yield from map(json.dumps, self._status(message))
                else:
                    if kind == "TRACE" and message["trace"].get("type") == "ERROR":
                        self.failures.append("the source reported an error")
                    yield line
        except Halt as e:
            self.failures.append(str(e))
        except (KeyError, TypeError, AttributeError):
            self.failures.append("the source sent a message that does not follow the Airbyte protocol")

    def finish(self, source_ok: bool = True) -> Iterator[str]:
        """Judge streams that never reported a status, then release what they earned."""
        if not source_ok:
            self.failures.append("the source exited with an error")
        for stream, stats in self.streams.items():
            if stats.closed:
                continue
            if self.failures:
                stats.failures.append("the run stopped before this stream finished")
            elif stats.started:
                stats.failures.append("the source never said this stream was finished")
            else:
                stats.complete = self._judge(stream)
            stats.closed = True
        for stream, message in list(self.held.items()):
            affected = [self.streams[stream]] if stream else list(self.streams.values())
            if not self.failures and all(s.complete for s in affected):
                yield json.dumps(self._release(message, stream or None))
        self.held.clear()

    def passed(self) -> bool:
        return not self.failures and all(s.complete for s in self.streams.values())

    def report(self, destination_ok: bool = True) -> dict[str, Any]:
        """Save and return the run's verdict. Contracts are learned only from runs that passed."""
        if self.quarantine_file:
            self.quarantine_file.close()
        if not destination_ok:
            self.failures.append("the destination exited with an error")
        passed = self.passed()
        run = {
            "id": self.run_id,
            "started": self.started,
            "finished": now(),
            "passed": passed,
            "records": self.records,
            "bytes": self.bytes,
            "cost": round(self.policy.budget.cost(self.records, self.bytes), 6),
            "failures": self.failures,
            "streams": {
                name: {
                    "passed": s.complete and destination_ok,
                    "records": s.records,
                    "quarantined": s.quarantined,
                    "fields": sorted(s.seen or s.learned),
                    "failures": s.failures,
                    "warnings": s.warnings,
                }
                for name, s in self.streams.items()
            },
        }
        learned = {n: s.learned for n, s in self.streams.items() if s.learned and n not in self.contracts}
        if passed and learned:
            contracts = dict(self.contracts)
            for name, types in learned.items():
                contracts[name] = {"fields": {f: t or ["any"] for f, t in types.items()}, "primary_key": []}
            self.store.save_contracts(self.policy.connection, contracts, "pipeline-guard", f"learned from run {self.run_id}")
        self.store.save_run(self.policy.connection, run)
        return run
