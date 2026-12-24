import copy
import json
import stat
import threading

import pytest
from test_connector import Image, streams
from test_console import GOOD, INVALID, NAME, Browser
from test_gate import rec, state, status

from pipeline_gate import vault
from pipeline_gate.cli import main
from pipeline_gate.store import Store


WORSE = [*(rec(i) for i in range(99)), rec(99, amount="OTHERSECRET"), state(1, count=100), status("COMPLETE")]


@pytest.fixture
def place(tmp_path):
    """A gated image, its volume, and a way to make keys as an operator would."""

    class Place:
        image, root, key = Image(tmp_path), tmp_path / "volume", tmp_path / "private.key"

        def create(self, *options, path=None):
            return main(["create-key", "--state-root", str(self.root), "--private-key", str(path or self.key), *options])

        def text(self):
            return "".join(f.read_text() for f in self.root.rglob("*") if f.is_file())

        def replay(self, *options, kind="string"):
            source = tmp_path / "catalog-for-replay.json"
            loose = copy.deepcopy(streams("users"))
            loose["streams"][0]["stream"]["json_schema"]["properties"]["amount"] = {"type": kind}
            source.write_text(json.dumps(loose))
            return main(["replay", "--state-dir", str(self.root / NAME), "--catalog", str(source), *options])

    Place.root.mkdir()
    return Place()


def test_with_a_key_no_value_reaches_the_volume(place):
    assert place.create() == 0
    code, _, errors, logs = place.image.write(INVALID, AIRBYTE_CONNECTION_ID=NAME)
    assert code == 0 and not errors and "unencrypted" not in json.dumps(logs)
    assert "SECRETVALUE" not in place.text() and "a@b.c" not in place.text()
    [entry] = Store(place.root / NAME).read_quarantine()
    assert set(entry) == {"run_id", "at", "stream", "error", "key", "sealed"}
    opened = vault.unseal(entry, place.key)
    assert json.loads(opened["message"])["record"]["data"]["amount"] == "SECRETVALUE"


def test_without_a_key_the_log_says_so(place):
    assert "stored unencrypted" in json.dumps(place.image.write(INVALID, AIRBYTE_CONNECTION_ID=NAME)[3])
    assert "stored unencrypted" not in json.dumps(place.image.write(GOOD, AIRBYTE_CONNECTION_ID=NAME)[3])


def test_the_private_key_never_touches_the_volume(place, capsys):
    assert place.create(path=place.root / "private.key") != 0
    assert not (place.root / vault.PUBLIC_NAME).exists()
    assert place.create() == 0
    line = place.key.read_text().strip()
    assert line.split()[1] not in place.text() and line.split()[1] not in "".join(capsys.readouterr())
    assert stat.S_IMODE(place.key.stat().st_mode) == 0o600


def test_the_private_key_can_be_printed_instead(place, capsys):
    assert place.create(path="-") == 0
    out = capsys.readouterr().out
    assert out.startswith(vault.PRIVATE_LABEL) and out.count("\n") == 1
    place.key.write_text(out)
    place.image.write(INVALID, AIRBYTE_CONNECTION_ID=NAME)
    assert place.replay("--private-key", str(place.key)) == 0


def test_records_from_before_the_key_are_encrypted_too(place):
    place.image.write(INVALID, AIRBYTE_CONNECTION_ID=NAME)
    place.image.write(INVALID, AIRBYTE_CONNECTION_ID="busy")
    assert "SECRETVALUE" in place.text()
    with Store(place.root / "busy").lock():
        assert place.create() == 0
    assert all("sealed" in e for e in Store(place.root / NAME).read_quarantine())
    assert "SECRETVALUE" in place.text(), "a connection with a running sync has to wait"
    place.image.write(GOOD, AIRBYTE_CONNECTION_ID="busy")
    assert "SECRETVALUE" not in place.text()


@pytest.mark.parametrize("damage", ["missing", "empty", "garbage", "private", "short"])
def test_a_key_problem_stops_the_sync_before_the_destination_starts(place, damage):
    place.create()
    place.image.write(INVALID, AIRBYTE_CONNECTION_ID=NAME)
    before = (place.root / NAME / "quarantine.jsonl").read_bytes()
    public = place.root / vault.PUBLIC_NAME
    contents = {"empty": "", "garbage": "\x00what", "private": place.key.read_text(), "short": f"{vault.PUBLIC_LABEL} QUJD\n"}
    public.unlink() if damage == "missing" else public.write_text(contents[damage])
    code, states, errors, _ = place.image.write(GOOD, AIRBYTE_CONNECTION_ID=NAME)
    told = json.dumps(errors)
    assert code != 0 and not states and not place.image.landed.exists()
    assert "could not run" in told and "config_error" in told
    assert place.key.read_text().split()[1] not in told
    assert (place.root / NAME / "quarantine.jsonl").read_bytes() == before


def test_a_new_key_leaves_old_records_readable(place):
    place.create()
    place.image.write(INVALID, AIRBYTE_CONNECTION_ID=NAME)
    old = place.key.read_text()
    assert place.create() != 0 and place.key.read_text() == old
    assert place.create("--replace") == 0
    assert place.key.read_text().startswith(old) and place.key.read_text().count("\n") == 2
    place.image.write(WORSE, AIRBYTE_CONNECTION_ID=NAME)
    entries = list(Store(place.root / NAME).read_quarantine())
    assert len({e["key"] for e in entries}) == 2
    assert [json.loads(vault.unseal(e, place.key)["message"])["record"]["data"]["amount"] for e in entries] == [
        "SECRETVALUE",
        "OTHERSECRET",
    ]
    place.key.write_text(old)
    with pytest.raises(vault.KeyProblem, match="another private key"):
        vault.unseal(entries[1], place.key)


def test_replace_does_not_append_to_a_file_that_is_not_a_key(place):
    place.create()
    place.key.write_text("my notes\n")
    public = (place.root / vault.PUBLIC_NAME).read_bytes()
    assert place.create("--replace") != 0
    assert place.key.read_text() == "my notes\n" and (place.root / vault.PUBLIC_NAME).read_bytes() == public


def test_altered_entries_are_not_opened(place):
    place.create()
    place.image.write(INVALID, AIRBYTE_CONNECTION_ID=NAME)
    [entry] = Store(place.root / NAME).read_quarantine()
    for change in ({"stream": "orders"}, {"error": "x"}, {"sealed": entry["sealed"][:-8] + "AAAAAAA="}, {"sealed": "%"}):
        with pytest.raises(vault.KeyProblem):
            vault.unseal({**entry, **change}, place.key)


def test_replay_opens_records_and_encrypts_what_stays(place, capsys):
    place.create()
    place.image.write(INVALID, AIRBYTE_CONNECTION_ID=NAME)
    capsys.readouterr()
    assert place.replay("--commit") != 0
    assert len(list(Store(place.root / NAME).read_quarantine())) == 1, "a missing key must not lose records"
    assert place.replay("--private-key", str(place.key)) == 0
    assert "SECRETVALUE" in capsys.readouterr().out
    assert place.replay("--private-key", str(place.key), "--commit", kind="number") == 0
    [left] = Store(place.root / NAME).read_quarantine()
    assert "sealed" in left and "SECRETVALUE" not in place.text()
    assert place.replay("--private-key", str(place.key), "--commit") == 0
    assert not list(Store(place.root / NAME).read_quarantine())


def test_the_console_opens_records_only_with_the_key(tmp_path):
    web = Browser(tmp_path)
    try:
        key = tmp_path / "private.key"
        web.server.console.private_key = key
        web.syncs(INVALID)
        assert web.call(f"/{NAME}")[1]["encrypted"] is False
        assert main(["create-key", "--state-root", str(web.root), "--private-key", str(key)]) == 0
        view = web.call(f"/{NAME}")[1]
        [group] = view["quarantine"]
        assert view["encrypted"] is True and group["count"] == 1
        path = f"/{NAME}/records?stream=users&error={group['error'].replace(' ', '%20')}"
        assert web.call(path)[1][0]["data"]["amount"] == "SECRETVALUE"
        key.rename(tmp_path / "elsewhere")
        code, answer = web.call(path)
        assert code == 409 and "no private key" in answer["error"]
        opened = [a for a in web.api("people")[1]["activity"] if "opened" in a["action"]]
        assert len(opened) == 1, "a failed attempt shows nothing, so it is not logged as opened"
    finally:
        web.server.shutdown()
        web.server.server_close()


def test_a_reader_never_sees_a_half_rewritten_file(place):
    for _ in range(3):
        place.image.write(INVALID, AIRBYTE_CONNECTION_ID=NAME)
    store, seen, done = Store(place.root / NAME), set(), threading.Event()

    def read():
        while not done.is_set():
            seen.add(len(list(store.read_quarantine())))

    reader = threading.Thread(target=read)
    reader.start()
    place.create()
    done.set()
    reader.join()
    assert seen == {3}
