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

    def accept(self, stream: str, name: Optional[str], reason: str, at: str, by: str) -> None:
        """Records a human decision that a flagged change is legitimate, and relearns the stream or one of its fields."""
        baseline = self.load_baseline()
        if stream not in baseline:
            raise StoreError(f"nothing has been learned about {stream}")
        if name:
            for run in baseline[stream]:
                for measure in ("fill", "lowest_fill"):
                    run.get(measure, {}).pop(name, None)
        else:
            del baseline[stream]
        self.append_receipt({"kind": "accept", "at": at, "stream": stream, "field": name, "reason": reason, "by": by})
        self.save_baseline(baseline)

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

    def append_receipt(self, body: dict[str, Any]) -> dict[str, Any]:
        existing = self.receipts()
        receipt = {**body, "prev": existing[-1]["hash"] if existing else GENESIS}
        receipt["hash"] = hashlib.sha256(canonical(receipt)).hexdigest()
        self._append(self.receipts_path, canonical(receipt) + b"\n")
        return receipt

    def verify_receipts(self) -> Optional[str]:
        """Returns a description of the first break in the chain, or None."""
        prev = GENESIS
        for index, receipt in enumerate(self.receipts(), 1):
            body = {k: v for k, v in receipt.items() if k != "hash"}
            if receipt.get("prev") != prev:
                return f"receipt {index} does not follow the one before it"
            if hashlib.sha256(canonical(body)).hexdigest() != receipt.get("hash"):
                return f"receipt {index} was altered"
            prev = receipt["hash"]
        return None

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
    counts = [run["records"] for run in history]
    if len(counts) < MIN_VOLUME_RUNS:
        return None
    middle = median(counts)
    spread = 1.4826 * median(abs(c - middle) for c in counts)
    return max(0.0, middle - max(4 * spread, 0.5 * middle))
