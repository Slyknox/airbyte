"""Durable gate state: learned baseline, quarantine file (encrypted if there is a key), and a hash-chained receipt log."""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
from contextlib import contextmanager
from pathlib import Path
from statistics import median
from typing import Any, Iterable, Iterator, Optional

from pipeline_gate import vault
from pipeline_gate.signals import ENOUGH, known_sensitive


HISTORY_LIMIT = 30
MIN_FILL_RUNS = 3
MIN_VOLUME_RUNS = 5
GENESIS = "0" * 64


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class StoreError(RuntimeError):
    pass


class Store:
    def __init__(self, directory: Path) -> None:
        self.directory = directory
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.baseline_path = directory / "baseline.json"
        self.quarantine_path = directory / "quarantine.jsonl"
        self.receipts_path = directory / "receipts.jsonl"
        self.alerts_path = directory / "alerts-sent.json"
        self.renames_path = directory / "renames.json"

    @contextmanager
    def lock(self) -> Iterator[None]:
        """One gate per connection: two would interleave the receipt chain and lose baseline updates."""
        with open(self.directory / ".lock", "w") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as e:
                raise StoreError(f"another gate is already using {self.directory}") from e
            yield

    # Baseline

    def load_baseline(self) -> dict[str, list[dict[str, Any]]]:
        if not self.baseline_path.exists():
            return {}
        try:
            return json.loads(self.baseline_path.read_text())
        except ValueError as e:
            raise StoreError(f"{self.baseline_path} is corrupt; restore it or delete it to relearn") from e

    def save_baseline(self, baseline: dict[str, list[dict[str, Any]]]) -> None:
        self._replace(self.baseline_path, canonical(baseline))

    def accept(
        self,
        stream: str,
        name: Optional[str],
        reason: str,
        at: str,
        by: str,
        sensitive: bool = False,
        rename: Optional[str] = None,
        proposal: Optional[str] = None,
    ) -> None:
        """Records a human decision that a flagged change is legitimate, and what follows from it: relearn the stream or one of its
        fields, allow sensitive data in a field, or load a renamed field under its old name."""
        if (sensitive or rename) and not name:
            raise StoreError("this needs a field")
        if sensitive and rename:
            raise StoreError("allowing sensitive data and renaming a field are two decisions")
        if rename == name and rename:
            raise StoreError("the old and the new name are the same")
        baseline, renames = self.load_baseline(), self.load_renames()
        if stream not in baseline and not sensitive:
            raise StoreError(f"nothing has been learned about {stream}")
        history = baseline.get(stream, [])
        if rename:
            renames[stream] = {**{k: v for k, v in renames.get(stream, {}).items() if v != name}, rename: name}
        elif sensitive:
            baseline[stream] = [*history, {"sensitive": {name: list(ENOUGH)}}][-HISTORY_LIMIT:]
        elif name:
            for run in history:
                for measure in ("fill", "lowest_fill", "scale"):
                    run.get(measure, {}).pop(name, None)
        else:
            allowed = known_sensitive(history)
            baseline[stream] = [{"sensitive": allowed}] if allowed else []
        extra = {
            **({"check": "sensitive_data"} if sensitive else {}),
            **({"rename": rename} if rename else {}),
            **({"proposal": proposal} if proposal else {}),
        }
        self.append_receipt({"kind": "accept", "at": at, "stream": stream, "field": name, "reason": reason, "by": by, **extra})
        self.save_baseline(baseline)
        if rename:
            self.save_renames(renames)

    # Renames that a person has approved: stream, then the field's new name, then the name it is loaded under

    def load_renames(self) -> dict[str, dict[str, str]]:
        try:
            return json.loads(self.renames_path.read_text())
        except FileNotFoundError:
            return {}
        except ValueError as e:
            raise StoreError(f"{self.renames_path} is corrupt; restore it or delete it") from e

    def save_renames(self, renames: dict[str, dict[str, str]]) -> None:
        self._replace(self.renames_path, canonical(renames))

    def undo_rename(self, stream: str, new: str, reason: str, at: str, by: str) -> None:
        renames = self.load_renames()
        old = renames.get(stream, {}).pop(new, None)
        if old is None:
            raise StoreError(f"{stream}.{new} is not renamed")
        self.append_receipt({"kind": "undo_rename", "at": at, "stream": stream, "field": old, "rename": new, "reason": reason, "by": by})
        self.save_renames({k: v for k, v in renames.items() if v})

    # Alerts already sent, so that one problem is not reported after every sync

    def load_alerts(self) -> dict[str, Any]:
        try:
            return json.loads(self.alerts_path.read_text())
        except (FileNotFoundError, ValueError):
            return {}

    def save_alerts(self, sent: dict[str, Any]) -> None:
        self._replace(self.alerts_path, canonical(sent))

    # Quarantine

    # Either every entry in the file is encrypted or none is, so the first one tells.

    def _first_is_sealed(self) -> Optional[bool]:
        entry = next(self.read_quarantine(), None)
        return None if entry is None else "sealed" in entry

    def _key(self) -> Optional[Any]:
        try:
            key = vault.public_key(self.directory.parent)
        except (vault.KeyProblem, OSError, ValueError) as e:
            raise StoreError(f"quarantined records cannot be encrypted: {e}") from e
        if key is None and self._first_is_sealed():
            raise StoreError(
                f"earlier quarantined records are encrypted, but {self.directory.parent / vault.PUBLIC_NAME} is missing; restore it"
            )
        return key

    def prepare_quarantine(self) -> bool:
        """Call with the lock, before a sync: finds key problems while nothing has been read yet, and encrypts what was written before
        there was a key. Returns whether records will be encrypted."""
        key = self._key()
        if key and self._first_is_sealed() is False:
            self.replace_quarantine(self.read_quarantine())
        return key is not None

    def append_quarantine(self, entries: list[dict[str, Any]]) -> None:
        if entries:
            self._append(self.quarantine_path, b"".join(self._protected(entries)))

    def _protected(self, entries: Iterable[dict[str, Any]]) -> Iterator[bytes]:
        key = self._key()
        for entry in entries:
            yield canonical(vault.seal(entry, key) if key and "sealed" not in entry else entry) + b"\n"

    def read_quarantine(self) -> Iterator[dict[str, Any]]:
        if self.quarantine_path.exists():
            with open(self.quarantine_path, "rb") as handle:
                for number, line in enumerate(handle, 1):
                    try:
                        yield json.loads(line)
                    except ValueError as e:
                        raise StoreError(f"line {number} of {self.quarantine_path} is damaged or still being written") from e

    def quarantine_size(self) -> int:
        return self.quarantine_path.stat().st_size if self.quarantine_path.exists() else 0

    def rewind_quarantine(self, size: int) -> None:
        """Drops what was added since the file had this size. For a sync that delivered nothing: the source sends its records again."""
        if self.quarantine_size() > size:
            with open(self.quarantine_path, "r+b") as handle:
                handle.truncate(size)
                os.fsync(handle.fileno())

    def replace_quarantine(self, entries: Iterable[dict[str, Any]]) -> None:
        self._replace(self.quarantine_path, self._protected(entries))

    # Receipts

    def receipts(self) -> list[dict[str, Any]]:
        if not self.receipts_path.exists():
            return []
        try:
            return [json.loads(line) for line in self.receipts_path.read_bytes().splitlines()]
        except ValueError as e:
            raise StoreError(f"{self.receipts_path} is corrupt") from e

    def delivered_in(self, month: str) -> tuple[int, int]:
        """Records and bytes delivered in a month such as 2026-12."""
        runs = [r for r in self.receipts() if r["kind"] == "run" and r["started_at"].startswith(month)]
        streams = [s for r in runs for s in r["streams"].values()]
        return sum(s["delivered"] for s in streams), sum(s.get("bytes", 0) for s in streams)

    def append_receipt(self, body: dict[str, Any]) -> dict[str, Any]:
        existing = self.receipts()
        receipt = {**body, "prev": existing[-1]["hash"] if existing else GENESIS}
        receipt["hash"] = hashlib.sha256(canonical(receipt)).hexdigest()
        self._append(self.receipts_path, canonical(receipt) + b"\n")
        return receipt

    def verify_receipts(self, expected: Iterable[str] = ()) -> Optional[str]:
        """Returns a description of the first break in the chain, or None. The hashes of receipts that were noted elsewhere show whether
        the end of the log was cut off, or the whole log was written again."""
        prev = GENESIS
        for index, receipt in enumerate(self.receipts(), 1):
            body = {k: v for k, v in receipt.items() if k != "hash"}
            if receipt.get("prev") != prev:
                return f"receipt {index} does not follow the one before it"
            if hashlib.sha256(canonical(body)).hexdigest() != receipt.get("hash"):
                return f"receipt {index} was altered"
            prev = receipt["hash"]
        missing = [h for h in expected if h not in {r["hash"] for r in self.receipts()}]
        return f"receipt {missing[0]} is not in the log" if missing else None

    @staticmethod
    def _append(path: Path, payload: bytes | Iterable[bytes]) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with os.fdopen(fd, "ab") as handle:
            handle.writelines([payload] if isinstance(payload, bytes) else payload)
            handle.flush()
            os.fsync(handle.fileno())

    @staticmethod
    def _replace(path: Path, payload: bytes | Iterable[bytes]) -> None:
        temporary = path.with_suffix(path.suffix + ".tmp")
        temporary.unlink(missing_ok=True)
        Store._append(temporary, payload)
        os.replace(temporary, path)


def expected_fill(history: list[dict[str, Any]], measure: str, name: str) -> Optional[float]:
    """Median of a fill measure ("fill" or "lowest_fill") across past runs, once enough of them have been seen."""
    rates = [run[measure][name] for run in history if name in run.get(measure, {})]
    return median(rates) if len(rates) >= MIN_FILL_RUNS else None


def volume_floor(history: list[dict[str, Any]]) -> Optional[float]:
    """Record count below which a run is anomalous. Widens with the stream's own variability."""
    counts = [run["records"] for run in history if "records" in run]
    if len(counts) < MIN_VOLUME_RUNS:
        return None
    middle = median(counts)
    spread = 1.4826 * median(abs(c - middle) for c in counts)
    return max(0.0, middle - max(4 * spread, 0.5 * middle))
