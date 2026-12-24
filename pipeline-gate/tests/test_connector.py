import json
import os
import signal
import subprocess
import sys
import time

import pytest
from test_gate import catalog, rec, state, status
from test_gate import catalog as streams

from pipeline_gate import connector
from pipeline_gate.store import Store

# Stands in for a destination: keeps what it was sent, then acknowledges its checkpoints.
DESTINATION = """
import sys
data = sys.stdin.read() if "write" in sys.argv else ""
open(sys.argv[1], "w").write(data)
for line in data.splitlines():
    if '"STATE"' in line:
        print(line)
if "write" not in sys.argv:
    print(*sys.argv[2:])
"""
SETTINGS = ("PIPELINE_GATE_CONNECTION", "AIRBYTE_CONNECTION_ID", "DATA_CHANNEL_MEDIUM", "PIPELINE_GATE_CONTRACT", "PIPELINE_GATE_HOLD_RUN")


class Image:
    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.landed = tmp_path / "landed"
        self.script = tmp_path / "destination.py"
        self.script.write_text(DESTINATION)
        self.env = {k: v for k, v in os.environ.items() if k not in SETTINGS}
        self.env |= {
            "PIPELINE_GATE_DESTINATION": f"{sys.executable} {self.script} {self.landed}",
            "PIPELINE_GATE_STATE_ROOT": str(tmp_path / "volume"),
            "AIRBYTE_CONNECTION_ID": "11111111-2222",
        }

    def command(self, durable, *args):
        code = f"import sys; from pipeline_gate import connector as c; c.on_volume = lambda p: {durable}; sys.exit(c.main(sys.argv[1:]))"
        return [sys.executable, "-c", code, *args]

    def write(self, messages, mode="append", durable=True, catalog=None, **env):
        path, config = self.tmp / "catalog.json", self.tmp / "config.json"
        path.write_text(json.dumps(catalog or streams("users", mode=mode)))
        config.write_text(json.dumps({"host": "db", "password": "p"}))
        self.landed.unlink(missing_ok=True)
        done = subprocess.run(
            self.command(durable, "write", "--config", str(config), "--catalog", str(path)),
            input="".join(json.dumps(m) + "\n" for m in messages).encode(),
            env=self.env | env,
            capture_output=True,
        )
        out = [json.loads(line) for line in done.stdout.splitlines()]
        errors = [m["trace"]["error"] for m in out if m["type"] == "TRACE"]
        return done.returncode, [m for m in out if m["type"] == "STATE"], errors, [m["log"] for m in out if m["type"] == "LOG"]


@pytest.fixture
def image(tmp_path):
    return Image(tmp_path)


def test_other_commands_reach_the_destination_unchanged(image):
    done = subprocess.run(image.command(True, "check", "--config", "a b.json"), env=image.env, capture_output=True, text=True)
    assert (done.returncode, done.stdout) == (0, "check --config a b.json\n")


def test_good_sync_acknowledges_checkpoints_and_keeps_state_per_connection(image):
    code, states, errors, _ = image.write([rec(1), state(1, count=1), status("COMPLETE")])
    assert (code, len(states), errors) == (0, 1, [])
    kept = Store(image.tmp / "volume" / "11111111-2222").receipts()
    assert [(r["kind"], r.get("succeeded")) for r in kept] == [("run", None), ("destination", True)]


def test_blocked_sync_tells_airbyte_why_and_acknowledges_nothing(image):
    code, states, errors, _ = image.write([rec("x"), *(rec(i) for i in range(9)), state(1, count=11)], mode="overwrite")
    assert (code, states) == (3, [])
    assert not image.landed.exists(), "the destination must not start"
    assert len(errors) == 1 and "source reported 11 records for this checkpoint, 10 arrived" in errors[0]["message"]


@pytest.mark.parametrize("mode", ["append", "overwrite"])
def test_quarantined_records_are_counted_out_for_the_destination_and_reported_to_airbyte(image, mode):
    code, states, _, _ = image.write([rec("x"), *(rec(i) for i in range(99)), state(1, count=100), status("COMPLETE")], mode=mode)
    sent = next(m["state"] for m in map(json.loads, image.landed.read_text().splitlines()) if m["type"] == "STATE")
    assert code == 0 and sent["sourceStats"]["recordCount"] == 99, "a destination that counts must see its own number"
    acknowledged = states[0]["state"]
    assert acknowledged["sourceStats"] == {"recordCount": 100}
    assert acknowledged["destinationStats"] == {"recordCount": 99, "rejectedRecordCount": 1}
    assert set(acknowledged) == {"type", "stream", "sourceStats", "destinationStats"}


@pytest.mark.parametrize(
    "claimed,records,failure_type", [(5, [rec(1)], "transient_error"), (20, [rec("x") for _ in range(20)], "config_error")]
)
def test_airbyte_retries_only_what_a_retry_can_fix(image, claimed, records, failure_type):
    _, _, errors, _ = image.write([*records, state(1, count=claimed)])
    assert errors[0]["failure_type"] == failure_type


def test_without_a_volume_invalid_records_block_instead_of_vanishing(image):
    messages = [rec("x"), *(rec(i) for i in range(99)), state(1, count=100)]
    code, states, errors, logs = image.write(messages, durable=False)
    assert (code, states) == (3, []) and "no durable place" in errors[0]["message"]
    assert logs[0]["level"] == "WARN"
    assert image.write(messages)[0] == 0, "the same records are quarantined when there is a volume"


@pytest.mark.parametrize(
    "env,reason",
    [
        ({"DATA_CHANNEL_MEDIUM": "SOCKET"}, "sockets"),
        ({"AIRBYTE_CONNECTION_ID": "../other"}, "../other"),
        ({"PIPELINE_GATE_HOLD_RUN": "yes"}, "PIPELINE_GATE_HOLD_RUN"),
        ({"PIPELINE_GATE_CONTRACT": "/missing.json"}, "/missing.json"),
    ],
)
def test_refuses_to_run_ungated(image, env, reason):
    code, states, errors, _ = image.write([rec(1), state(1)], mode="overwrite", **env)
    assert (code, states) == (2, []) and reason in errors[0]["message"]
    assert not image.landed.exists()


def test_contract_is_picked_up_from_the_volume(image):
    directory = image.tmp / "volume" / "11111111-2222"
    directory.mkdir(parents=True)
    (directory / "contract.json").write_text(json.dumps({"version": 1, "streams": {"users": {"rules": {"amount": {"max": 1}}}}}))
    assert image.write([*(rec(i) for i in range(20)), state(1)])[0] == 3


@pytest.mark.parametrize(
    "setting,mode,held", [("auto", "overwrite", True), ("auto", "append", False), ("always", "append", True), ("never", "overwrite", False)]
)
def test_hold(setting, mode, held):
    assert connector.should_hold(setting, catalog("users", mode=mode)) is held


def test_cancelled_sync_stops_the_destination_before_its_input_ends(image):
    (image.tmp / "config.json").write_text("{}")
    image.script.write_text(
        "import sys, time\nopen(sys.argv[1], 'w').write('started')\nsys.stdin.read()\nopen(sys.argv[1], 'w').write('finished')\n"
    )
    path = image.tmp / "catalog.json"
    path.write_text(json.dumps(catalog("users")))
    process = subprocess.Popen(
        image.command(True, "write", "--config", str(image.tmp / "config.json"), "--catalog", str(path), "--x"),
        stdin=subprocess.PIPE,
        env=image.env,
    )
    deadline = time.time() + 20
    while not (image.landed.exists() and image.landed.read_text()) and time.time() < deadline:
        time.sleep(0.05)
    time.sleep(0.3)
    process.send_signal(signal.SIGTERM)
    assert process.wait(timeout=20) == 128 + signal.SIGTERM
    assert image.landed.read_text() == "started"


def test_connection_is_recognised_by_where_its_data_goes(image):
    config = {"host": "db", "schema": "a", "password": "p", "tunnel": {"ssh_key": "k", "tunnel_user_password": "p"}}
    name = connector.connection_name({}, config, catalog("users", "orders"))
    rotated = config | {"password": "new", "tunnel": {"ssh_key": "k", "tunnel_user_password": "new"}}
    assert connector.connection_name({}, rotated, catalog("orders", "users")) == name
    assert connector.connection_name({}, config | {"schema": "b"}, catalog("users", "orders")) != name
    assert connector.connection_name({}, config, catalog("users")) != name
    assert image.write([rec(1), state(1, count=1)], AIRBYTE_CONNECTION_ID="")[0] == 0
    assert [p.name.startswith("auto-") for p in (image.tmp / "volume").iterdir()] == [True]


@pytest.mark.parametrize("minimum,code,held", [(4, 3, True), (0, 0, False)])
def test_replacing_sync_that_airbyte_calls_append(image, minimum, code, held):
    """Airbyte's name for an overwrite to a destination that supports refreshes: append, with a minimum generation."""
    c = catalog("users")
    c["streams"][0] |= {"generation_id": 4, "minimum_generation_id": minimum, "sync_id": 1}
    assert connector.should_hold("auto", c) is held
    for i in range(5):
        assert image.write([*(rec(j) for j in range(100)), state(i, count=100), status("COMPLETE")], catalog=c)[0] == 0
    result, states, errors, _ = image.write([state(9, count=0), status("COMPLETE")], catalog=c)
    assert result == code, "an empty source must not empty the table"
    assert not held or (states == [] and "0 records, expected at least" in errors[0]["message"] and not image.landed.exists())


def test_observe_mode_delivers_a_sync_that_would_be_blocked_and_says_so(image):
    messages = [rec("x"), *(rec(i) for i in range(9)), state(1, count=11), status("COMPLETE")]
    code, states, errors, logs = image.write(messages, mode="overwrite", PIPELINE_GATE_MODE="observe")
    assert (code, len(states), errors) == (0, 1, [])
    assert [json.loads(line) for line in image.landed.read_text().splitlines()] == messages
    text = "\n".join(log["message"] for log in logs)
    assert "observe mode: everything was delivered" in text and "observe: source_count" in text


def test_a_contract_can_enforce_one_connection_while_the_image_observes(image):
    directory = image.tmp / "volume" / "11111111-2222"
    directory.mkdir(parents=True)
    (directory / "contract.json").write_text(json.dumps({"mode": "enforce"}))
    assert image.write([rec(1), state(1, count=2)], PIPELINE_GATE_MODE="observe")[0] == 3


def test_a_misspelt_mode_stops_the_sync(image):
    code, _, errors, _ = image.write([rec(1)], PIPELINE_GATE_MODE="observing")
    assert code == 2 and "PIPELINE_GATE_MODE" in errors[0]["message"] and not image.landed.exists()


def test_a_failed_destination_is_logged_with_the_receipts(image):
    image.script.write_text("import sys; sys.stdin.read(); sys.exit(1)")
    code, _, _, logs = image.write([rec(1), state(1, count=1), status("COMPLETE")])
    receipts = Store(image.tmp / "volume" / "11111111-2222").receipts()
    assert code == 4 and receipts[-1]["succeeded"] is False
    assert any(log["message"].endswith(receipts[-1]["hash"]) for log in logs), "the sync's log anchors the receipt log"
