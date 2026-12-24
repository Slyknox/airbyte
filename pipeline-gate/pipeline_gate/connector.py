"""Runs as the entrypoint of a destination image, so that Airbyte sees an ordinary destination.

Airbyte gives a connector no flags of its own, throws its disk away after every sync, and reads problems from stdout.
So settings come from the environment, state lives on a mounted volume, and results are reported as Airbyte messages.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from pipeline_gate import alerts
from pipeline_gate.contract import MODES, ContractError, sync_mode
from pipeline_gate.runner import BLOCKED, OK, USAGE, deliver, load_json, option, run_env, summary
from pipeline_gate.store import Store, StoreError


DEFAULT_STATE_ROOT = "/local/pipeline-gate"
# A second attempt can succeed only when the data was damaged on the way. Airbyte does not retry a config_error.
RETRYABLE = {"source_count", "damaged_message"}
CREDENTIAL = re.compile(r"passw|secret|token|credential|private|api_?key|access_?key", re.IGNORECASE)


def emit(message: dict[str, Any]) -> None:
    """The destination shares stdout, so this is called only while it is not running."""
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()


def emit_log(level: str, text: str) -> None:
    emit({"type": "LOG", "log": {"level": level, "message": f"pipeline-gate: {text}"}})


def emit_error(text: str, failure_type: str) -> None:
    error = {"message": text, "internal_message": text, "failure_type": failure_type}
    emit({"type": "TRACE", "trace": {"type": "ERROR", "emitted_at": time.time() * 1000, "error": error}})


def on_volume(path: Path) -> bool:
    """Whether a path is on something mounted into the container, rather than on the container's own disk."""
    path = path.absolute()
    while not os.path.ismount(path):
        path = path.parent
    return path != Path("/")


def connection_name(environ: dict[str, str], config: dict[str, Any], catalog: dict[str, Any]) -> str:
    """Most Airbyte syncs do not tell a destination which connection it serves, so by default the name is derived from where the
    data goes: the destination's settings, without credentials so that they can be rotated, and the set of streams."""
    name = environ.get("PIPELINE_GATE_CONNECTION") or environ.get("AIRBYTE_CONNECTION_ID")
    if name:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
            raise ContractError(f"the connection name {name!r} cannot be used as a directory name")
        return name
    streams = sorted([s["stream"].get("namespace") or "", s["stream"]["name"]] for s in catalog["streams"])
    return "auto-" + hashlib.sha256(json.dumps([without_credentials(config), streams], sort_keys=True).encode()).hexdigest()[:16]


def without_credentials(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: without_credentials(v) for k, v in value.items() if not CREDENTIAL.search(k)}
    return [without_credentials(v) for v in value] if isinstance(value, list) else value


def should_hold(setting: str, catalog: dict[str, Any]) -> bool:
    """Overwrite syncs are held in full by default, because some destinations drop the old table as soon as they start."""
    if setting not in ("auto", "always", "never"):
        raise ContractError(f"PIPELINE_GATE_HOLD_RUN must be auto, always or never, not {setting}")
    if setting == "auto":
        return any(sync_mode(s).startswith("overwrite") for s in catalog.get("streams", []))
    return setting == "always"


def blocked_message(receipt: dict[str, Any]) -> tuple[str, str]:
    reasons, checks = [], set()
    for key, stream in receipt["streams"].items():
        for finding in stream["findings"]:
            if finding["severity"] == "block":
                reasons.append(f"{key}: {finding['detail']}")
                checks.add(finding["check"])
    withheld = sum(s["withheld"] for s in receipt["streams"].values())
    text = f"Pipeline Gate held back {withheld} records. " + "; ".join(reasons)
    causes = checks - {"shared_checkpoint"}
    return text, "transient_error" if causes and causes <= RETRYABLE else "config_error"


def send_alerts(environ: dict[str, str], root: Path, store: Optional[Store], receipt: dict[str, Any], name: str, retrying: bool) -> None:
    path = Path(environ.get("PIPELINE_GATE_ALERTS", root / "alerts.json"))
    try:
        if not path.exists() and "PIPELINE_GATE_ALERTS" not in environ:
            return
        settings = alerts.load(path)
        facts = {"Airbyte job": "WORKER_JOB_ID", "Destination": "WORKER_CONNECTOR_IMAGE"}
        context = [f"{label}: {environ[variable]}" for label, variable in facts.items() if environ.get(variable)]
        for problem in alerts.notify(settings, store, receipt, settings["names"].get(name, name), context, retrying):
            emit_log("WARN", problem)
    except (ContractError, OSError) as e:
        emit_log("WARN", f"no alerts were sent: {e}")


def write(command: list[str], environ: dict[str, str]) -> int:
    if environ.get("DATA_CHANNEL_MEDIUM", "STDIO").upper() == "SOCKET":
        # Records would go from source to destination over sockets, past the gate.
        raise ContractError("this connection moves records over sockets, which the gate cannot check")
    catalog = load_json(option(command, "--catalog"))
    hold = should_hold(environ.get("PIPELINE_GATE_HOLD_RUN", "auto"), catalog)
    mode = environ.get("PIPELINE_GATE_MODE", "enforce")
    if mode not in MODES:
        raise ContractError(f"PIPELINE_GATE_MODE must be one of {', '.join(MODES)}, not {mode}")
    root = Path(environ.get("PIPELINE_GATE_STATE_ROOT", DEFAULT_STATE_ROOT))
    durable = on_volume(root)
    with tempfile.TemporaryDirectory() as scratch:
        if durable:
            directory = root / connection_name(environ, load_json(option(command, "--config")), catalog)
            if not directory.exists():
                emit_log("INFO", f"first sync seen for this destination and set of streams, learning in {directory}")
        else:
            directory = Path(scratch)
            emit_log(
                "WARN",
                f"{root} is not on a mounted volume, so nothing is remembered between syncs: checks that need history are off, "
                "and any invalid record blocks its stream because it cannot be quarantined safely",
            )
        store = Store(directory)
        contract: Optional[str] = environ.get("PIPELINE_GATE_CONTRACT")
        if contract is None and (directory / "contract.json").exists():
            contract = str(directory / "contract.json")
        lines: list[str] = []
        with store.lock():
            code, receipt = deliver(command, store, contract, hold=hold, durable=durable, log=lines.append, observe=mode == "observe")
        for text in [*lines, *summary(receipt)]:
            emit_log("INFO", text)
        retrying = False
        if code == BLOCKED:
            text, failure = blocked_message(receipt)
            emit_error(text, failure)
            retrying = failure == "transient_error"
        # Airbyte has the result by now, so a slow or broken alert cannot hide it.
        if code in (OK, BLOCKED):
            send_alerts(environ, root, store if durable else None, receipt, directory.name if durable else "a sync", retrying)
    return code


def main(argv: list[str]) -> int:
    environ = dict(os.environ)
    destination = shlex.split(environ.get("PIPELINE_GATE_DESTINATION", ""))
    try:
        if not destination:
            raise ContractError("PIPELINE_GATE_DESTINATION does not name the destination's entrypoint")
        command = [*destination, *argv]
        if argv[:1] != ["write"]:
            sys.stdout.flush()
            os.execvpe(command[0], command, run_env())
        return write(command, environ)
    except (ContractError, StoreError, OSError) as e:
        emit_error(f"Pipeline Gate could not run: {e}", "config_error")
        return USAGE
