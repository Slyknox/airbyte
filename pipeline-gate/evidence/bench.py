"""Measures gate throughput on synthetic records. Usage: PYTHONPATH=. python evidence/bench.py [records]"""

import io
import json
import resource
import sys
import tempfile
import time
from pathlib import Path

from pipeline_gate.contract import compile_contract
from pipeline_gate.gate import Gate
from pipeline_gate.store import Store


N = int(sys.argv[1]) if len(sys.argv) > 1 else 300_000
FIELDS = {f"s{i}": {"type": ["null", "string"]} for i in range(10)} | {f"n{i}": {"type": ["null", "number"]} for i in range(10)}
CATALOG = {"streams": [{"stream": {"name": "t", "json_schema": {"properties": FIELDS}}, "destination_sync_mode": "append"}]}


def lines():
    data = {k: "some text value" if k[0] == "s" else 12.5 for k in FIELDS}
    record = json.dumps({"type": "RECORD", "record": {"stream": "t", "emitted_at": 1, "data": data}}).encode() + b"\n"
    state = {"type": "STREAM", "stream": {"stream_descriptor": {"name": "t"}, "stream_state": {}}}
    checkpoint = json.dumps({"type": "STATE", "state": state}).encode() + b"\n"
    for i in range(N):
        yield record
        if i % 10_000 == 9_999:
            yield checkpoint


class Null(io.RawIOBase):
    size = 0

    def write(self, b):
        self.size += len(b)
        return len(b)


for attempt in range(3):
    with tempfile.TemporaryDirectory() as d:
        sink = Null()
        gate = Gate(compile_contract(CATALOG)[0], Store(Path(d)), sink)
        start = time.perf_counter()
        gate.run(lines())
        took = time.perf_counter() - start
        print(
            f"{N / took:,.0f} records/s, {sink.size / took / 1e6:.0f} MB/s, 20 fields, peak {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} MB"
        )
