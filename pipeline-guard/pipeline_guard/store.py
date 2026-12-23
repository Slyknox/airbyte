"""On-disk state: contracts, run history, approvals, quarantine and a tamper-evident audit log."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import tempfile
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


GENESIS = "0" * 64


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class StoreError(RuntimeError):
    pass


class Store:
    def __init__(self, root: str | Path, audit_key: bytes | None = None) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.audit_key = audit_key

    @contextlib.contextmanager
    def lock(self, name: str, *, wait: bool = True) -> Iterator[None]:
        with open(self.root / f".{name}.lock", "w") as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
            except BlockingIOError as e:
                raise StoreError(f"another run holds the lock for {name}") from e
            yield

    def _open_append(self, path: Path) -> Any:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        return os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "a", encoding="utf-8")

    def _read_json(self, path: Path, default: Any) -> Any:
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return default
        except json.JSONDecodeError as e:
            raise StoreError(f"{path} is damaged: {e}") from e

    def _write_json(self, path: Path, value: Any) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp = tempfile.mkstemp(dir=path.parent)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)

    # Contracts

    def contracts(self, connection: str) -> dict[str, Any]:
        return self._read_json(self.root / "contracts" / f"{connection}.json", {})

    def save_contracts(self, connection: str, contracts: dict[str, Any], actor: str, reason: str) -> None:
        self._write_json(self.root / "contracts" / f"{connection}.json", contracts)
        digest = hashlib.sha256(json.dumps(contracts, sort_keys=True).encode()).hexdigest()
        self.audit("contract_saved", {"connection": connection, "actor": actor, "reason": reason, "sha256": digest})

    # Run history

    def runs(self, connection: str) -> list[dict[str, Any]]:
        path = self.root / "runs" / f"{connection}.jsonl"
        if not path.exists():
            return []
        try:
            return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
        except json.JSONDecodeError as e:
            raise StoreError(f"{path} is damaged: {e}") from e

    def save_run(self, connection: str, run: dict[str, Any]) -> None:
        with self._open_append(self.root / "runs" / f"{connection}.jsonl") as handle:
            handle.write(json.dumps(run, sort_keys=True) + "\n")
        self.audit("run_finished", {"connection": connection, "run": run})

    def quarantine(self, connection: str, run_id: str) -> Any:
        return self._open_append(self.root / "quarantine" / connection / f"{run_id}.jsonl")

    # Approvals and one-time overrides

    def pending(self) -> dict[str, Any]:
        return self._read_json(self.root / "approvals.json", {})

    def propose(self, connection: str, contracts: dict[str, Any], actor: str, reason: str) -> str:
        with self.lock("approvals"):
            pending = self.pending()
            base = self.contracts(connection)
            body = {"connection": connection, "contracts": contracts, "base": base, "actor": actor, "reason": reason}
            proposal_id = hashlib.sha256(json.dumps([body, now()], sort_keys=True).encode()).hexdigest()[:12]
            pending[proposal_id] = body
            self._write_json(self.root / "approvals.json", pending)
            self.audit("contract_proposed", {"id": proposal_id, "connection": connection, "actor": actor, "reason": reason})
        return proposal_id

    def decide(self, proposal_id: str, approve: bool, actor: str) -> dict[str, Any]:
        with self.lock("approvals"):
            pending = self.pending()
            if proposal_id not in pending:
                raise StoreError(f"no pending proposal {proposal_id}")
            proposal = pending[proposal_id]
            if approve and self.contracts(proposal["connection"]) != proposal["base"]:
                raise StoreError("the contract changed after this was proposed; propose it again")
            del pending[proposal_id]
            if approve:
                self.save_contracts(proposal["connection"], proposal["contracts"], actor, f"approved {proposal_id}")
            self._write_json(self.root / "approvals.json", pending)
            self.audit("contract_approved" if approve else "contract_rejected", {"id": proposal_id, "actor": actor})
        return proposal

    def add_override(self, connection: str, stream: str, actor: str, reason: str) -> None:
        with self.lock("overrides"):
            path = self.root / "overrides.json"
            overrides = self._read_json(path, {})
            overrides.setdefault(connection, {})[stream] = {"actor": actor, "reason": reason}
            self._write_json(path, overrides)
            self.audit("volume_override_added", {"connection": connection, "stream": stream, "actor": actor, "reason": reason})

    def take_override(self, connection: str, stream: str) -> bool:
        with self.lock("overrides"):
            path = self.root / "overrides.json"
            overrides = self._read_json(path, {})
            if overrides.get(connection, {}).pop(stream, None) is None:
                return False
            self._write_json(path, overrides)
            self.audit("volume_override_used", {"connection": connection, "stream": stream})
            return True

    # Audit log: each entry commits to the one before it.

    def _digest(self, entry: dict[str, Any]) -> str:
        body = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
        if self.audit_key:
            return hmac.new(self.audit_key, body, hashlib.sha256).hexdigest()
        return hashlib.sha256(body).hexdigest()

    @staticmethod
    def _last_entry(path: Path) -> dict[str, Any] | None:
        try:
            with open(path, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                handle.seek(max(0, handle.tell() - 4_000_000))
                return json.loads(handle.read().splitlines()[-1])
        except (FileNotFoundError, IndexError, json.JSONDecodeError):
            return None

    def audit(self, event: str, detail: dict[str, Any]) -> None:
        path = self.root / "audit.jsonl"
        with self.lock("audit"):
            count, previous = 0, GENESIS
            head = self._read_json(self.root / "audit.head.json", None)
            if head:
                count, previous = head["count"], head["hash"]
            last = self._last_entry(path)
            if last and last.get("seq") == count + 1 and last.get("prev") == previous:
                # The process died after writing an entry and before recording it as the head.
                count, previous = last["seq"], last["hash"]
            entry = {"seq": count + 1, "at": now(), "event": event, "detail": detail, "prev": previous}
            entry["hash"] = self._digest(entry)
            with self._open_append(path) as handle:
                handle.write(json.dumps(entry, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            self._write_json(self.root / "audit.head.json", {"count": entry["seq"], "hash": entry["hash"]})

    def verify_audit(self) -> tuple[bool, str]:
        path = self.root / "audit.jsonl"
        with self.lock("audit"):
            head = self._read_json(self.root / "audit.head.json", {"count": 0, "hash": GENESIS})
            lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        previous = GENESIS
        for number, line in enumerate(lines, 1):
            try:
                entry = json.loads(line)
                claimed = entry.pop("hash")
            except (json.JSONDecodeError, KeyError, AttributeError):
                return False, f"entry {number} is unreadable"
            if entry.get("seq") != number or entry.get("prev") != previous:
                return False, f"entry {number} does not follow the one before it"
            if not hmac.compare_digest(claimed, self._digest(entry)):
                return False, f"entry {number} was altered, or the audit key is wrong"
            previous = claimed
        if head["count"] != len(lines) or head["hash"] != previous:
            return False, "entries are missing from the end of the log"
        return True, f"{len(lines)} entries verified"
