"""What the receipt log is used for: status, track record, proposals by agents, and the commands around them."""

import io
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import pytest
from test_gate import catalog, rec, state, status
from test_signals import renamed, sync

from pipeline_gate import agent, cli, ledger, odcs
from pipeline_gate.contract import ContractError, compile_contract
from pipeline_gate.gate import Gate
from pipeline_gate.store import Store, StoreError


GOOD = sync(rec(i) for i in range(40))
RENAMED = sync(renamed(i) for i in range(40))
EMPTIED = sync(rec(i, email=None) for i in range(40))


class Root:
    def __init__(self, path):
        self.path = path
        self.store = Store(path / "orders")

    def sync(self, messages, **kwargs):
        contracts, _ = compile_contract(catalog("users"), kwargs.pop("contract", None))
        return Gate(contracts, self.store, io.BytesIO(), **kwargs).run([json.dumps(m).encode() for m in messages])

    def cli(self, *args):
        return cli.main([args[0], "--state-dir", str(self.store.directory), *args[1:]])


@pytest.fixture
def root(tmp_path):
    return Root(tmp_path)


# Status


def test_status_is_good_only_after_a_finished_good_sync(root):
    assert ledger.problems([]) == ["there has been no sync"]
    receipt = root.sync(GOOD, wrapped=True)
    assert root.cli("status") == 3, "the destination has not confirmed it"
    root.store.append_receipt({"kind": "destination", "run_id": receipt["run_id"], "at": "now", "succeeded": True})
    assert root.cli("status") == 0 and root.cli("status", "--max-age-hours", "1") == 0
    later = datetime.now(timezone.utc) + timedelta(hours=30)
    assert "30.0 hours ago" in ledger.problems(root.store.receipts(), 24, later)[0]
    receipt = root.sync(GOOD, wrapped=True)
    root.store.append_receipt({"kind": "destination", "run_id": receipt["run_id"], "at": "now", "succeeded": False})
    assert ledger.problems(root.store.receipts()) == ["the destination failed in the last sync"]


def test_status_reports_blocked_observed_and_incomplete_syncs(root):
    for _ in range(3):
        root.sync(GOOD)
    root.sync(EMPTIED, observe=True)
    assert "would have been blocked" in ledger.problems(root.store.receipts())[0]
    root.sync(EMPTIED)
    assert ledger.problems(root.store.receipts()) == ["the last sync was blocked"]
    root.sync([rec(1), state(1), status("INCOMPLETE")])
    assert ledger.problems(root.store.receipts()) == ["the source did not complete users"]


def test_status_of_a_connection_that_does_not_exist_is_an_error(root):
    assert cli.main(["status", "--state-dir", str(root.path / "typo")]) == 2 and not (root.path / "typo").exists()


def test_the_end_of_the_log_cannot_be_cut_off_unnoticed_with_a_hash_from_the_sync_log(root):
    root.sync(GOOD)
    last = root.sync(GOOD)["hash"]
    assert root.cli("verify", "--expect", last) == 0
    lines = root.store.receipts_path.read_bytes().splitlines(keepends=True)
    root.store.receipts_path.write_bytes(lines[0])
    assert root.cli("verify") == 0 and root.cli("verify", "--expect", last) == 3


# Track record


def test_track_record_counts_a_lasting_problem_once_and_an_accepted_one_as_a_false_alarm(root):
    for _ in range(3):
        root.sync(GOOD)
    root.sync(EMPTIED)
    root.sync(EMPTIED)
    assert ledger.track_record(root.store.receipts()) == {"field_vanished": {"raised": 1, "accepted": 0, "open": 1}}
    root.sync(GOOD)
    root.sync(EMPTIED)
    root.store.accept("users", "email", "intended", "now", "Ana")
    root.sync(EMPTIED)
    assert ledger.track_record(root.store.receipts()) == {"field_vanished": {"raised": 2, "accepted": 1, "open": 0}}


def test_a_rename_is_not_a_false_alarm(root):
    for _ in range(3):
        root.sync(GOOD)
    root.sync(RENAMED)
    root.store.accept("users", "email", "r", "now", "Ana", rename="mail")
    root.sync(RENAMED)
    assert ledger.track_record(root.store.receipts()) == {"field_vanished": {"raised": 1, "accepted": 0, "open": 0}}


# Agents


class Client:
    def __init__(self, root):
        self.root = root

    def raw(self, *messages):
        answers = io.BytesIO()
        lines = [m if isinstance(m, bytes) else json.dumps(m).encode() for m in messages]
        agent.serve(self.root.path, "Helper", io.BytesIO(b"\n".join(lines) + b"\n"), answers)
        return [json.loads(line) for line in answers.getvalue().splitlines()]

    def call(self, name, **arguments):
        [answer] = self.raw({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}})
        text = answer["result"]["content"][0]["text"]
        return answer["result"]["isError"], text if answer["result"]["isError"] else json.loads(text)

    def propose(self, action="rename", rename_from="mail", field="email", stream="users", reason="same values as before", **more):
        arguments = {
            "connection": "orders",
            "stream": stream,
            "field": field,
            "action": action,
            "reason": reason,
            "rename_from": rename_from,
        }
        return self.call("propose_decision", **{k: v for k, v in {**arguments, **more}.items() if v is not None})


@pytest.fixture
def client(root):
    for _ in range(3):
        root.sync([*GOOD[:-2], rec("SECRETVALUE"), state(1), status("COMPLETE")])
    root.sync(RENAMED)
    return Client(root)


def test_the_protocol(client):
    start = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}
    answers = client.raw(start, {"jsonrpc": "2.0", "method": "notifications/initialized"}, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                         {"jsonrpc": "2.0", "id": "x", "method": "nope"}, b"not json", b"[]", {"jsonrpc": "2.0", "id": 9, "method": "ping"})  # fmt: skip
    assert answers[0]["result"]["protocolVersion"] == "2025-06-18"
    assert [t["name"] for t in answers[1]["result"]["tools"]] == ["list_connections", "get_connection", "propose_decision"]
    assert [a.get("error", {}).get("code") for a in answers[2:]] == [-32601, -32700, -32600, None]


def test_an_agent_sees_what_happened_but_no_values_and_no_names_of_people(client):
    client.root.store.accept("users", "amount", "old decision", "now", "Ana Example")
    failed, view = client.call("get_connection", connection="orders")
    assert not failed and view["state"] == "blocked" and view["not_ready_because"] == ["the last sync was blocked"]
    assert view["quarantine"][0]["count"] == 3 and view["checks"]["field_vanished"]["raised"] == 1
    assert view["streams"][0]["findings"][-1]["actions"] == ["accept", "rename"]
    assert "SECRETVALUE" not in json.dumps(view) and "Ana Example" not in json.dumps(view) and "a@b.c" not in json.dumps(view)


def test_a_proposal_changes_nothing_until_a_person_approves_it(client):
    store = client.root.store
    baseline = store.load_baseline()
    failed, answer = client.propose()
    assert not failed and answer["proposal"] == "proposal-1"
    assert store.load_renames() == {} and store.load_baseline() == baseline
    assert client.root.sync(RENAMED)["verdict"] == "blocked"
    [waiting] = ledger.open_proposals(store.receipts())
    assert (waiting["by"], waiting["rename"]) == ("Helper (agent)", "mail"), "it outlives another blocked sync"
    assert client.root.cli("accept", "--stream", "users", "--field", "email", "--rename-from", "mail", "--reason", "checked") == 0
    assert ledger.open_proposals(store.receipts()) == []
    assert client.root.sync(RENAMED)["verdict"] == "passed"


@pytest.mark.parametrize("change, problem", [
    ({"rename_from": "other"}, "no open finding"), ({"field": "amount"}, "no open finding"), ({"action": "allow_sensitive_data", "rename_from": None}, "no open"),
    ({"stream": "../x"}, "no open finding"), ({"reason": " "}, "reason"), ({"reason": "x" * 501}, "reason"), ({"rename_from": None}, "rename_from"),
    ({"connection": "../../etc"}, "does not exist"), ({"approve": "yes"}, "unknown arguments"),
])  # fmt: skip
def test_an_agent_can_only_propose_what_fits(client, change, problem):
    before = client.root.store.receipts_path.read_bytes()
    failed, text = client.propose(**change)
    assert failed and problem in text and client.root.store.receipts_path.read_bytes() == before


def test_an_agent_cannot_repeat_itself_or_ignore_a_rejection(client, capsys):
    assert not client.propose()[0]
    assert "already is a proposal" in client.propose()[1]
    assert client.root.cli("proposals") == 0 and "--rename-from mail" in capsys.readouterr().out
    assert client.root.cli("proposals", "--reject", "proposal-1") == 0
    assert "rejected" in client.propose()[1]
    assert client.root.cli("proposals", "--reject", "proposal-1") == 2
    client.root.sync(RENAMED)
    assert not client.propose()[0], "a new sync is a new situation"


def test_an_agent_is_told_to_wait_during_a_sync(client):
    with client.root.store.lock():
        failed, text = client.propose()
    assert failed and "already using" in text


def test_the_server_runs_as_a_command(client):
    request = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n"
    command = [sys.executable, "-m", "pipeline_gate", "mcp", "--state-root", str(client.root.path)]
    done = subprocess.run(command, input=request, capture_output=True, text=True, timeout=30)
    assert done.returncode == 0 and len(json.loads(done.stdout)["result"]["tools"]) == 3


# Commands


def test_renames_can_be_listed_and_undone_on_the_command_line(client, capsys):
    client.root.cli("accept", "--stream", "users", "--field", "email", "--rename-from", "mail", "--reason", "r")
    assert client.root.cli("renames") == 0 and capsys.readouterr().out == "users: mail is loaded as email\n"
    assert client.root.cli("renames", "--remove", "mail") == 2
    assert client.root.cli("renames", "--remove", "mail", "--stream", "users", "--reason", "r") == 0
    assert capsys.readouterr().out == "" and client.root.sync(RENAMED)["verdict"] == "blocked"


def test_a_decision_that_fits_nothing_is_pointed_out(client, capsys):
    client.root.cli("accept", "--stream", "users", "--field", "emial", "--rename-from", "mail", "--reason", "r")
    assert "check the names" in capsys.readouterr().err


def test_contradictory_decisions_are_refused(root):
    root.sync(GOOD)
    for how in ({"sensitive": True}, {"rename": "x"}):
        with pytest.raises(StoreError, match="needs a field"):
            root.store.accept("users", None, "r", "now", "Ana", **how)
    with pytest.raises(StoreError, match="same"):
        root.store.accept("users", "email", "r", "now", "Ana", rename="email")


def test_report_shows_what_observe_mode_found(client, capsys):
    client.root.sync(GOOD, observe=True)
    client.root.sync(EMPTIED, observe=True)
    capsys.readouterr()
    client.root.cli("report")
    report = json.loads(capsys.readouterr().out)
    assert report["observed"] == {"runs": 2, "would_have_been_blocked": 1}
    assert report["checks"]["field_vanished"] == {"raised": 2, "accepted": 0, "open": 1}


# Contracts in the Open Data Contract Standard

ODCS = """
apiVersion: v3.1.0
kind: DataContract
id: users
schema:
  - name: customer
    physicalName: users
    properties:
      - {name: id, logicalType: integer, primaryKey: true}
      - name: email
        required: true
        logicalTypeOptions: {maxLength: 100, format: email}
        quality:
          - {metric: invalidValues, mustBe: 0, arguments: {pattern: "@"}}
          - {metric: duplicateValues, mustBeLessThan: 10}
          - {type: text, description: Verified by the system.}
      - {name: amount, logicalTypeOptions: {exclusiveMinimum: 0, maximum: 1000}}
      - {name: tags, enum: [{value: a}, {value: b}]}
      - {name: gone, required: true}
    quality:
      - {metric: rowCount, mustBeGreaterThan: 10}
  - name: other
"""


def test_an_open_data_contract_becomes_rules_and_nothing_is_dropped_silently():
    contract, left = odcs.convert(ODCS, catalog("users"))
    assert contract["streams"]["users"]["rules"] == {
        "id": {"not_null": True},
        "email": {"not_null": True, "max_length": 100, "pattern": "@"},
        "amount": {"above": 0, "max": 1000},
        "tags": {"enum": ["a", "b"]},
    }
    assert left == ["customer: quality check rowCount", "customer.email: format", "customer.email: quality check duplicateValues",
                    "customer.gone: not in the catalog", "other: not in the catalog"]  # fmt: skip


def test_imported_rules_are_enforced(root):
    contract, _ = odcs.convert(ODCS, catalog("users"))
    errors = {None: 0}
    for data in ({"email": None}, {"email": "nobody"}, {"amount": 0}, {"amount": 1000}, {"amount": 1001}, {"email": "@" * 101}):
        streams, _ = compile_contract(catalog("users"), contract)
        errors[streams["users"].validate(rec(1, **data)["record"]["data"])] = data
    assert set(errors) == {None, "email: must not be null", "email: does not match pattern", "amount: at or below exclusive minimum",
                           "amount: above maximum", "email: too long"}  # fmt: skip


@pytest.mark.parametrize(
    "text", ["a: [", "kind: DataContract\napiVersion: v2.2.0", "[]", "kind: DataContract\napiVersion: v3.0.0\nschema: {a: 1}"]
)
def test_other_files_are_refused(text):
    with pytest.raises(ContractError):
        odcs.convert(text, catalog("users"))


def test_import_contract_prints_a_contract(tmp_path, capsys):
    (tmp_path / "c.yaml").write_text(ODCS)
    (tmp_path / "catalog.json").write_text(json.dumps(catalog("users")))
    assert cli.main(["import-contract", str(tmp_path / "c.yaml"), "--catalog", str(tmp_path / "catalog.json")]) == 0
    printed = capsys.readouterr()
    assert json.loads(printed.out)["version"] == 1 and "not enforced: customer: quality check rowCount" in printed.err
