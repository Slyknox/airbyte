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

from pipeline_gate.contract import ContractError, compile_contract
from pipeline_gate.gate import SPOOL_BYTES, Gate, restore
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
        for f in s["findings"]:
            yield f"  {f['severity']}: {f['check']}: {f['detail']}"
    for key, count in receipt["unknown_streams"].items():
        yield f"{key}: {count} records for a stream that is not in the catalog were not forwarded"
    yield f"verdict {receipt['verdict']}, waiting mostly on {receipt['bottleneck']} {receipt['seconds']}"


def exit_code(receipt: dict[str, Any]) -> int:
    return {"passed": OK, "blocked": BLOCKED}.get(receipt["verdict"], DOWNSTREAM)


def run_gate(
    sink: IO[bytes], catalog: str, store: Store, contract: Optional[str], log: Log, learn: bool = True, durable: bool = True
) -> dict[str, Any]:
    encrypted = store.prepare_quarantine()
    contracts, skipped = compile_contract(load_json(catalog), load_json(contract))
    for item in skipped:
        log(f"warning: schema keyword not enforced: {item}")
    receipt = Gate(contracts, store, sink, learn=learn, durable=durable).run(sys.stdin.buffer)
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
    command: list[str], store: Store, contract: Optional[str], *, hold: bool, log: Log, learn: bool = True, durable: bool = True
) -> tuple[int, dict[str, Any]]:
    """Feeds stdin through the gate into a destination. With `hold`, the destination starts only once the whole sync has passed."""
    store.prepare_quarantine()  # Also here, because a destination that has started could take a failure for an empty sync.
    catalog = option(command, "--catalog")
    if hold:
        with tempfile.SpooledTemporaryFile(max_size=SPOOL_BYTES) as held:
            receipt = run_gate(held, catalog, store, contract, log, learn, durable)
            if receipt["verdict"] != "passed":
                log("destination was not started")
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
            return (OK if succeeded and taken else DOWNSTREAM), receipt
    destination = Destination(command)
    try:
        receipt = run_gate(destination.stdin, catalog, store, contract, log, learn, durable)
    finally:
        succeeded = destination.finish()
    return exit_code(receipt) or (OK if succeeded else DOWNSTREAM), receipt
