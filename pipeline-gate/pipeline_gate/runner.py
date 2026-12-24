"""Runs a destination behind the gate. Shared by the command line and the container entrypoint."""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import IO, Any, Callable, Iterator, Optional

from pipeline_gate.contract import ContractError, compile_budget, compile_contract, observing
from pipeline_gate.gate import SPOOL_BYTES, Gate, now, restore
from pipeline_gate.store import Store


OK, USAGE, BLOCKED, DOWNSTREAM = 0, 2, 3, 4
Log = Callable[[str], None]


def load_json(path: Optional[str]) -> Any:
    if path is None:
        return None
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as e:
        raise ContractError(f"cannot read {path}: {e}") from e


def option(command: list[str], name: str) -> str:
    if name not in command[:-1]:
        raise ContractError(f"the destination command has no {name}")
    return command[command.index(name) + 1]


def summary(receipt: dict[str, Any]) -> Iterator[str]:
    for key, s in receipt["streams"].items():
        yield f"{key}: received {s['received']}, delivered {s['delivered']}, quarantined {s['quarantined']}, withheld {s['withheld']}"
        for change, count in s.get("renamed", {}).items():
            yield f"  renamed: {change} in {count} records" + (" (only to check them)" if receipt["mode"] == "observe" else "")
        for f in s["findings"]:
            yield f"  {f['severity']}: {f['check']}: {f['detail']}"
    for key, count in receipt["unknown_streams"].items():
        yield f"{key}: {count} records for a stream that is not in the catalog" + (
            " were not forwarded" if receipt["mode"] != "observe" else ""
        )
    if receipt["mode"] == "observe":
        yield "observe mode: everything was delivered, and nothing was held back"
    yield f"verdict {receipt['verdict']}, waiting mostly on {receipt['bottleneck']} {receipt['seconds']}"


def exit_code(receipt: dict[str, Any]) -> int:
    return {"passed": OK, "blocked": BLOCKED}.get(receipt["verdict"], DOWNSTREAM)


def run_gate(
    sink: IO[bytes],
    catalog: str,
    store: Store,
    contract: Optional[str],
    log: Log,
    learn: bool = True,
    durable: bool = True,
    observe: bool = False,
    **how: bool,
) -> dict[str, Any]:
    encrypted = store.prepare_quarantine()
    rules = load_json(contract)
    contracts, skipped = compile_contract(load_json(catalog), rules)
    for item in skipped:
        log(f"warning: schema keyword not enforced: {item}")
    gate = Gate(contracts, store, sink, learn, durable, compile_budget(rules), observe=observing(rules, observe), **how)
    receipt = gate.run(sys.stdin.buffer)
    if not encrypted and any(s["quarantined"] for s in receipt["streams"].values()):
        log("warning: quarantined records are stored unencrypted; to encrypt them, run pipeline-gate create-key")
    return receipt


def run_env() -> dict[str, str]:
    """The packaged executable points the loader at its own libraries, which would break the destination."""
    env = dict(os.environ)
    if getattr(sys, "frozen", False):
        original = env.pop("LD_LIBRARY_PATH_ORIG", None)
        env.pop("LD_LIBRARY_PATH", None)
        if original is not None:
            env["LD_LIBRARY_PATH"] = original
    return env


class Destination:
    """A running destination: takes the gated stream, and passes its output on with the checkpoint counts put right."""

    def __init__(self, command: list[str]) -> None:
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=run_env())
        assert self.process.stdin and self.process.stdout
        self.stdin: IO[bytes] = self.process.stdin
        self._output = threading.Thread(target=self._forward, args=(self.process.stdout,))
        self._output.start()
        signal.signal(signal.SIGTERM, self._stop)

    @staticmethod
    def _forward(output: IO[bytes]) -> None:
        for line in output:
            sys.stdout.buffer.write(restore(line))
            sys.stdout.buffer.flush()

    def _stop(self, signum: int, _: Any) -> None:
        # Stop the destination before its input closes, or it could take the cut-off stream for a finished one.
        self.process.terminate()
        raise SystemExit(128 + signum)

    def finish(self) -> bool:
        """Closes the input and waits. Returns whether the destination succeeded."""
        try:
            self.stdin.close()
        except BrokenPipeError:
            pass
        self._output.join()
        return self.process.wait() == 0


def deliver(
    command: list[str],
    store: Store,
    contract: Optional[str],
    *,
    hold: bool,
    log: Log,
    learn: bool = True,
    durable: bool = True,
    observe: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Feeds stdin through the gate into a destination. With `hold`, the destination starts only once the whole sync has passed.
    With `observe`, it is never held."""
    store.prepare_quarantine()  # Also here, because a destination that has started could take a failure for an empty sync.
    catalog = option(command, "--catalog")
    observe = observing(load_json(contract), observe)

    def confirm(receipt: dict[str, Any], succeeded: bool) -> None:
        """The gate seals its receipt before the destination has finished, so how that ended is logged on its own. The hash goes to the
        sync's log, which is kept elsewhere: with it, `verify --expect` can tell whether the end of the receipt log was cut off."""
        last = store.append_receipt({"kind": "destination", "run_id": receipt["run_id"], "at": now(), "succeeded": succeeded})
        log(f"receipt {last['hash']}")

    if hold and not observe:
        with tempfile.SpooledTemporaryFile(max_size=SPOOL_BYTES) as held:
            receipt = run_gate(held, catalog, store, contract, log, learn, durable, held=True, wrapped=True)
            if receipt["verdict"] != "passed":
                log("destination was not started")
                log(f"receipt {receipt['hash']}")
                return exit_code(receipt), receipt
            held.seek(0)
            destination = Destination(command)
            try:
                shutil.copyfileobj(held, destination.stdin)
                taken = True
            except BrokenPipeError:
                log("destination stopped reading")
                taken = False
            finally:
                succeeded = destination.finish()
            confirm(receipt, succeeded and taken)
            return (OK if succeeded and taken else DOWNSTREAM), receipt
    destination = Destination(command)
    try:
        receipt = run_gate(destination.stdin, catalog, store, contract, log, learn, durable, observe, wrapped=True)
    finally:
        succeeded = destination.finish()
    confirm(receipt, succeeded)
    return exit_code(receipt) or (OK if succeeded else DOWNSTREAM), receipt
