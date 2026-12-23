import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from pipeline_gate.cli import main
from pipeline_gate.contract import ContractError, compile_contract
from pipeline_gate.gate import Gate
from pipeline_gate.store import Store

SCHEMA = {
    "type": "object",
    "properties": {
        "id": {"type": "integer"},
        "email": {"type": ["null", "string"]},
        "amount": {"type": ["null", "number"]},
        "tags": {"type": "array", "items": {"type": "string"}},
        "at": {"type": "string", "format": "date-time"},
    },
}


def catalog(*names, mode="append"):
    return {
        "streams": [
            {
                "stream": {"name": n, "json_schema": SCHEMA, "source_defined_primary_key": [["id"]]},
                "sync_mode": "incremental",
                "destination_sync_mode": mode,
            }
            for n in names
        ]
    }


def rec(i, stream="users", **data):
    return {"type": "RECORD", "record": {"stream": stream, "emitted_at": 1, "data": {"id": i, "email": "a@b.c", "amount": 1.5, **data}}}


def state(cursor, stream="users", count=None):
    body = {"type": "STREAM", "stream": {"stream_descriptor": {"name": stream}, "stream_state": {"cursor": cursor}}}
    if count is not None:
        body["sourceStats"] = {"recordCount": count}
    return {"type": "STATE", "state": body}


def status(value, stream="users"):
    return {
        "type": "TRACE",
        "trace": {"type": "STREAM_STATUS", "emitted_at": 1, "stream_status": {"stream_descriptor": {"name": stream}, "status": value}},
    }


class Harness:
    def __init__(self, tmp_path):
        self.store = Store(tmp_path / "state")

    def run(self, messages, cat=None, contract=None, **kwargs):
        out = io.BytesIO()
        contracts, _ = compile_contract(cat or catalog("users"), contract)
        lines = [m if isinstance(m, bytes) else json.dumps(m).encode() + b"\n" for m in messages]
        receipt = Gate(contracts, self.store, out, **kwargs).run(lines)
        self.raw = out.getvalue()
        return receipt, [json.loads(line) for line in self.raw.splitlines()]

    def train(self, runs=5, n=40, **kwargs):
        for _ in range(runs):
            receipt, _ = self.run([*(rec(i) for i in range(n)), state(n), status("COMPLETE")], **kwargs)
            assert receipt["verdict"] == "passed"


@pytest.fixture
def h(tmp_path):
    return Harness(tmp_path)


def kinds(messages):
    return [m["type"] for m in messages]


def checks(receipt, stream="users"):
    return {f["check"] for f in receipt["streams"][stream]["findings"] if f["severity"] == "block"}


def test_clean_stream_passes_through_byte_identical(h):
    messages = [status("STARTED"), rec(1), rec(2), state(2, count=2), status("COMPLETE")]
    receipt, _ = h.run(messages)
    assert receipt["verdict"] == "passed"
    assert h.raw == b"".join(json.dumps(m).encode() + b"\n" for m in messages)


def test_invalid_record_is_on_disk_before_its_checkpoint_is_sent(h):
    contracts, _ = compile_contract(catalog("users"))
    seen = []

    class Sink(io.BytesIO):
        def write(self, line):
            if b'"STATE"' in line:
                seen.append(len(list(h.store.read_quarantine())))
            return super().write(line)

    lines = [json.dumps(m).encode() for m in [*(rec(i) for i in range(99)), rec("bad"), state(1)]]
    receipt = Gate(contracts, h.store, Sink()).run(lines)
    assert seen == [1]
    s = receipt["streams"]["users"]
    assert (s["received"], s["delivered"], s["quarantined"], s["withheld"]) == (100, 99, 1, 0)


def test_bad_batch_withholds_checkpoint_and_everything_after(h):
    receipt, out = h.run(
        [*(rec(i) for i in range(20)), state(20), *(rec("x") for _ in range(20)), state(40), rec(41), state(41), status("COMPLETE")]
    )
    assert receipt["verdict"] == "blocked" and checks(receipt) == {"invalid_rate"}
    assert [m["state"]["stream"]["stream_state"]["cursor"] for m in out if m["type"] == "STATE"] == [20]
    assert out[-1]["trace"]["stream_status"]["status"] == "INCOMPLETE"
    s = receipt["streams"]["users"]
    assert (s["delivered"], s["withheld"], s["checkpoints_released"], s["checkpoints_withheld"]) == (20, 21, 1, 2)
    assert not list(h.store.read_quarantine()), "the source will resend these, so quarantining them would duplicate"


@pytest.mark.parametrize("spelling", ["type", "state_type"])
def test_blocked_stream_does_not_stop_others(h, spelling):
    messages = [*(rec("x") for _ in range(20)), state(1), rec(1, "orders"), state(1, "orders")]
    for m in messages:
        if m["type"] == "STATE":
            m["state"][spelling] = m["state"].pop("type")
    receipt, out = h.run(messages, cat=catalog("users", "orders"))
    assert receipt["streams"]["users"]["blocked"] and not receipt["streams"]["orders"]["blocked"]
    assert kinds(out) == ["RECORD", "STATE"]


@pytest.mark.parametrize("kind", ["GLOBAL", "LEGACY"])
def test_shared_checkpoint_is_all_or_nothing(h, kind):
    receipt, out = h.run(
        [rec(1, "orders"), *(rec("x") for _ in range(20)), {"type": "STATE", "state": {"type": kind, "data": {}}}],
        cat=catalog("users", "orders"),
    )
    assert out == [] and checks(receipt, "orders") == {"shared_checkpoint"}


def test_source_count_mismatch_blocks(h):
    receipt, out = h.run([rec(1), rec(2), state(2, count=3)])
    assert checks(receipt) == {"source_count"} and out == []


def test_damaged_message_blocks_but_stray_text_does_not(h):
    receipt, out = h.run([b"starting up\n", rec(1), state(1)])
    assert receipt["verdict"] == "passed" and receipt["unparsed_lines"] == 1 and len(out) == 2
    receipt, out = h.run([rec(1), b'{"type": "RECORD", "record": {"stre\n', state(1)])
    assert checks(receipt) == {"damaged_message"} and out == []


def test_renamed_field_is_caught_and_named(h):
    h.train()
    renamed = [rec(i) for i in range(40)]
    for m in renamed:
        m["record"]["data"]["email_address"] = m["record"]["data"].pop("email")
    receipt, out = h.run([*renamed, state(80), status("COMPLETE")])
    assert checks(receipt) == {"field_vanished"}
    assert "possibly renamed to email_address" in str(receipt["streams"]["users"]["findings"])
    assert "RECORD" not in kinds(out) and "STATE" not in kinds(out)


def test_vanished_field_is_caught_across_checkpoints_too_small_to_judge(h):
    h.train()
    messages = []
    for i in range(40):
        messages.append(rec(i, email=None))
        if i % 10 == 9:
            messages.append(state(i))
    receipt, out = h.run([*messages, status("COMPLETE")])
    assert checks(receipt) == {"field_vanished"} and out[-1]["trace"]["stream_status"]["status"] == "INCOMPLETE"


def test_checkpoint_that_is_normally_sparse_does_not_block(h):
    messages = [*(rec(i, email=None) for i in range(30)), state(30), *(rec(i) for i in range(270)), state(300), status("COMPLETE")]
    for _ in range(5):
        receipt, _ = h.run(messages)
        assert receipt["verdict"] == "passed"


def test_blocked_run_is_not_learned_and_accept_relearns(h, capsys):
    h.train()
    before = h.store.load_baseline()
    vanished = [*(rec(i, email=None) for i in range(40)), state(80), status("COMPLETE")]
    assert h.run(vanished)[0]["verdict"] == "blocked"
    assert h.store.load_baseline() == before
    assert main(["accept", "--state-dir", str(h.store.directory), "--stream", "users", "--field", "email", "--reason", "retired"]) == 0
    assert h.run(vanished)[0]["verdict"] == "passed"


@pytest.mark.parametrize("mode,verdict", [("overwrite", "blocked"), ("append", "passed")])
def test_volume_drop_blocks_only_where_it_would_replace_data(h, mode, verdict):
    h.train(cat=catalog("users", mode=mode))
    receipt, out = h.run([status("STARTED"), status("COMPLETE")], cat=catalog("users", mode=mode))
    assert receipt["verdict"] == verdict
    assert "volume_drop" in str(receipt["streams"]["users"]["findings"])
    assert out[-1]["trace"]["stream_status"]["status"] == ("INCOMPLETE" if verdict == "blocked" else "COMPLETE")


def test_failed_source_run_is_not_learned(h):
    h.run([rec(1), state(1), {"type": "TRACE", "trace": {"type": "ERROR", "error": {"message": "x"}}}])
    assert h.store.load_baseline() == {}


@pytest.mark.parametrize("policy,delivered,verdict", [("warn", 20, "passed"), ("quarantine", 0, "blocked"), ("block", 0, "blocked")])
def test_unknown_field_policy(h, policy, delivered, verdict):
    receipt, _ = h.run([*(rec(i, extra=1) for i in range(20)), state(1)], contract={"policy": {"on_unknown_field": policy}})
    assert (receipt["streams"]["users"]["delivered"], receipt["verdict"]) == (delivered, verdict)


def test_no_values_in_receipts(h):
    receipt, _ = h.run([rec("SECRET-1"), rec(1, email=99887766), state(1)])
    assert "SECRET" not in json.dumps(receipt) and "99887766" not in json.dumps(receipt)


def test_destination_failure_is_reported_and_not_learned(h):
    class Dead(io.BytesIO):
        def write(self, _):
            raise BrokenPipeError

    contracts, _ = compile_contract(catalog("users"))
    receipt = Gate(contracts, h.store, Dead()).run([json.dumps(m).encode() for m in [rec(1), state(1)]])
    assert receipt["verdict"] == "destination_failed" and receipt["streams"]["users"]["withheld"] == 1
    assert h.store.load_baseline() == {}


@pytest.mark.parametrize(
    "data,ok",
    [
        ({"id": 1}, True),
        ({"id": 1.0}, True),
        ({"id": True}, False),
        ({"id": None}, False),
        ({"id": 1, "amount": None}, True),
        ({"id": 1, "amount": "1"}, False),
        ({"id": 1, "amount": -1}, False),
        ({"id": 1, "tags": ["a", None]}, True),
        ({"id": 1, "tags": ["a", 1]}, False),
        ({"id": 1, "at": "2026-01-02T03:04:05Z"}, True),
        ({"id": 1, "at": "yesterday"}, False),
        ([1], False),
    ],
)
def test_record_rules(data, ok):
    contract = {"policy": {"check_formats": True}, "streams": {"users": {"rules": {"amount": {"min": 0}}}}}
    contracts, _ = compile_contract(catalog("users"), contract)
    assert (contracts["users"].validate(data) is None) == ok


@pytest.mark.parametrize(
    "contract",
    [
        {"polcy": {}},
        {"version": 2},
        {"policy": {"max_invalid_rat": 0.1}},
        {"policy": {"max_invalid_rate": 5}},
        {"policy": {"on_volume_drop": "maybe"}},
        {"streams": {"user": {}}},
        {"streams": {"users": {"rules": {"emial": {"not_null": True}}}}},
        {"streams": {"users": {"rules": {"email": {"regex": "x"}}}}},
        {"streams": {"users": {"rules": {"email": {"pattern": "("}}}}},
    ],
)
def test_mistyped_contract_refuses_to_start(contract):
    with pytest.raises(ContractError):
        compile_contract(catalog("users"), contract)


def test_unenforced_keywords_are_reported():
    cat = catalog("users")
    cat["streams"][0]["stream"]["json_schema"] = {"properties": {"id": {"not": {"type": "string"}}}}
    assert compile_contract(cat)[1] == ["id: not"]


def test_receipt_chain_detects_edits(h):
    h.train(runs=3)
    assert h.store.verify_receipts() is None
    lines = h.store.receipts_path.read_text().splitlines()
    h.store.receipts_path.write_text("\n".join([lines[0], lines[1].replace('"delivered":40', '"delivered":41'), lines[2]]) + "\n")
    assert h.store.verify_receipts() == "receipt 2 was altered"
    h.store.receipts_path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    assert "does not follow" in h.store.verify_receipts()


def test_second_gate_on_same_state_is_refused(h, tmp_path):
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(catalog("users")))
    with h.store.lock():
        assert main(["filter", "--state-dir", str(h.store.directory), "--catalog", str(path)]) == 2


@pytest.mark.parametrize("mode,landed,code", [("overwrite", 40, 0), ("overwrite", 0, 3), ("append_dedup", 12, 0), ("append_dedup", 0, 3)])
def test_reconcile(h, tmp_path, mode, landed, code):
    h.train(runs=1, cat=catalog("users", mode=mode))
    path = tmp_path / "counts.json"
    path.write_text(json.dumps({"users": landed}))
    assert main(["reconcile", "--state-dir", str(h.store.directory), "--counts", str(path)]) == code


def test_replay_releases_records_the_contract_now_allows(h, tmp_path, capsys):
    strict = {"streams": {"users": {"rules": {"amount": {"max": 1}}}}}
    h.run([*(rec(i, amount=0) for i in range(98)), rec(98), rec("bad"), state(1)], contract=strict)
    path = tmp_path / "catalog.json"
    path.write_text(json.dumps(catalog("users")))
    args = ["replay", "--state-dir", str(h.store.directory), "--catalog", str(path)]
    assert main(args) == 0
    assert len(list(h.store.read_quarantine())) == 2
    capsys.readouterr()
    assert main([*args, "--commit"]) == 0
    assert json.loads(capsys.readouterr().out)["record"]["data"]["id"] == 98
    assert len(list(h.store.read_quarantine())) == 1


DESTINATION = "import sys; open(sys.argv[1], 'w').write(sys.stdin.read()); sys.exit(int(sys.argv[2]))"


@pytest.mark.parametrize("hold", [False, True])
@pytest.mark.parametrize("good,exit_code,expected", [(True, 0, 0), (True, 1, 4), (False, 0, 3)])
def test_wrap(tmp_path, hold, good, exit_code, expected):
    cat, landed = tmp_path / "catalog.json", tmp_path / "landed"
    cat.write_text(json.dumps(catalog("users")))
    messages = [*(rec(i if good else "x") for i in range(20)), state(1)]
    result = subprocess.run(
        [sys.executable, "-m", "pipeline_gate", "wrap", "--state-dir", str(tmp_path / "s"), *(["--hold-run"] if hold else []), "--"]
        + [sys.executable, "-c", DESTINATION, str(landed), str(exit_code), "write", "--catalog", str(cat)],
        input="".join(json.dumps(m) + "\n" for m in messages),
        text=True,
        cwd=Path(__file__).parent.parent,
        stderr=subprocess.PIPE,
    )
    assert result.returncode == expected, result.stderr
    if hold and not good:
        assert not landed.exists(), "the destination must not have been started"
    else:
        assert len(landed.read_text().splitlines()) == (21 if good else 0)


def test_wrap_leaves_other_commands_alone(tmp_path):
    assert main(["wrap", "--state-dir", str(tmp_path), "--", sys.executable, "-c", "import sys; sys.exit(7)", "check"]) == 7
