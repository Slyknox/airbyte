import http.client
import json
import threading
from urllib.parse import quote

import pytest
from test_connector import Image
from test_gate import rec, state, status

from pipeline_gate import agent, console
from pipeline_gate.store import Store, StoreError


PASSWORD = "correct horse battery"
NAME = "11111111-2222"
GOOD = [*(rec(i) for i in range(100)), state(1, count=100), status("COMPLETE")]
EMPTY = [*(rec(i, email=None) for i in range(100)), state(1, count=100), status("COMPLETE")]
LOST = [*(rec(i) for i in range(90)), state(1, count=100), status("COMPLETE")]
INVALID = [*(rec(i) for i in range(99)), rec(99, amount="SECRETVALUE"), state(1, count=100), status("COMPLETE")]


class Browser:
    def __init__(self, tmp_path):
        self.image = Image(tmp_path)
        self.root = tmp_path / "volume"
        self.root.mkdir()
        self.server = console.serve(self.root, 0)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.session = ""
        self.session = self.api("link/use", {"link": self.server.accounts.setup_token, "name": "Ana", "password": PASSWORD})[1]["session"]

    def raw(self, method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        headers = {
            "X-Console-Session": self.session,
            "Content-Type": "application/json",
            **{k.replace("_", "-"): v for k, v in headers.items()},
        }
        connection.request(method, path, None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        return response, response.read().decode()

    def api(self, path, body=None, session=None):
        response, text = self.raw(
            "GET" if body is None else "POST", "/api/" + path, body, X_Console_Session=self.session if session is None else session
        )
        return response.status, json.loads(text)

    def call(self, path, body=None):
        return self.api("connections" + path, body)

    def add(self, name, role):
        """Invites a person, lets them choose a password, and returns their session."""
        link = self.api("people", {"name": name, "role": role})[1]["link"]
        return self.api("link/use", {"link": link, "password": PASSWORD}, session="")[1]["session"]

    def syncs(self, *runs):
        return [self.image.write(m)[0] for m in runs]


@pytest.fixture
def web(tmp_path):
    browser = Browser(tmp_path)
    yield browser
    browser.server.shutdown()
    browser.server.server_close()


def accept(web, field="email", reason="moved to another table", stream="users"):
    return web.call(f"/{NAME}/accept", {"stream": stream, "field": field, "reason": reason})


def test_a_person_resolves_a_block_and_the_next_sync_passes(web):
    assert web.syncs(GOOD, GOOD, GOOD, EMPTY, EMPTY) == [0, 0, 0, 3, 3]
    [listed] = web.call("")[1]
    assert (listed["state"], listed["streak"], listed["totals"]["withheld"]) == ("blocked", 2, 100)
    [finding] = web.call(f"/{NAME}")[1]["streams"][0]["findings"]
    assert (finding["field"], finding["actions"], finding["accepted"]) == ("email", ["accept"], False)

    code, view = accept(web)
    assert (code, view["state"], view["log_problem"]) == (200, "accepted", None)
    assert (view["decisions"][0]["reason"], view["decisions"][0]["by"]) == ("moved to another table", "Ana")
    assert web.syncs(EMPTY) == [0]
    assert web.call(f"/{NAME}")[1]["state"] == "passed"


def test_a_block_is_accepted_only_once_and_only_with_a_reason(web):
    web.syncs(GOOD, GOOD, GOOD, EMPTY)
    assert accept(web, reason="  ")[0] == 400
    assert accept(web, field="amount")[0] == 409
    assert accept(web, field=None)[0] == 409, "accepting the whole stream would forget more than the page said"
    assert accept(web, stream="other")[0] == 409
    assert [accept(web)[0], accept(web)[0]] == [200, 409]
    assert len([r for r in Store(web.root / NAME).receipts() if r["kind"] == "accept"]) == 1


def test_lost_records_cannot_be_accepted(web):
    web.syncs(GOOD, LOST)
    view = web.call(f"/{NAME}")[1]
    assert view["state"] == "blocked" and not view["streams"][0]["findings"][0]["actions"]
    assert accept(web, field=None)[0] == 409


def test_nothing_changes_while_a_sync_runs(web):
    web.syncs(GOOD, GOOD, GOOD, EMPTY)
    with Store(web.root / NAME).lock():
        code, answer = accept(web)
    assert (code, answer["error"]) == (409, "A sync is running. Try again when it has finished.")


def test_record_values_appear_only_when_asked_for(web):
    web.syncs(GOOD, INVALID)
    view = web.call(f"/{NAME}")[1]
    assert view["state"] == "quarantined" and "SECRETVALUE" not in json.dumps(view)
    [group] = view["quarantine"]
    [record] = web.call(f"/{NAME}/records?stream=users&error={quote(group['error'])}")[1]
    assert record["data"]["amount"] == "SECRETVALUE"


CALLS = {
    # path, body, and the least powerful role that may use it
    "me": (None, "viewer"),
    "connections": (None, "viewer"),
    f"connections/{NAME}": (None, "viewer"),
    f"connections/{NAME}/records?stream=users&error=x": (None, "operator"),
    f"connections/{NAME}/accept": ({"stream": "users", "field": "email", "reason": "r"}, "operator"),
    "people": (None, "admin"),
    "people ": ({"name": "New", "role": "admin"}, "admin"),
    "people/Ana/link": ({}, "admin"),
    "people/Ana/role": ({"role": "viewer"}, "admin"),
    "people/Vic/remove": ({}, "admin"),
}


def test_every_call_needs_a_session(web):
    web.syncs(GOOD)
    for path, (body, _) in CALLS.items():
        for session in ("", "wrong", "\xe9"):
            code, answer = web.api(path.strip(), body, session=session)
            assert (code, answer) == (401, {"error": "Sign in to continue."})
    page = web.raw("GET", "/", X_Console_Session="")[1]
    assert web.server.accounts.setup_token not in page and NAME not in page


def test_each_role_may_do_only_its_own_part(web):
    web.syncs(GOOD, GOOD, GOOD, EMPTY)
    sessions = {"viewer": web.add("Vic", "viewer"), "operator": web.add("Olu", "operator"), "admin": web.add("Ada", "admin")}
    ranks = list(sessions)
    for role, session in sessions.items():
        for path, (body, least) in CALLS.items():
            if ranks.index(role) < ranks.index(least):
                assert web.api(path.strip(), body, session=session)[0] == 403, (role, path)
    assert web.api(f"connections/{NAME}")[1]["state"] == "blocked", "nothing that was refused may have happened"
    assert [p["name"] for p in web.api("people")[1]["people"]] == ["Ada", "Ana", "Olu", "Vic"]
    body = CALLS[f"connections/{NAME}/accept"][0]
    assert web.api(f"connections/{NAME}/accept", body, session=sessions["operator"])[1]["decisions"][0]["by"] == "Olu"


def test_a_request_from_another_website_is_refused(web):
    for kind in ("text/plain", "application/x-www-form-urlencoded", ""):
        assert web.raw("POST", "/api/sign-in", {"name": "Ana", "password": PASSWORD}, Content_Type=kind)[0].status == 415
    assert web.raw("POST", "/api/sign-in", {"name": "Ana", "password": "\ud800"})[0].status == 400


def test_opening_records_is_logged_with_the_name(web):
    web.syncs(GOOD, INVALID)
    olu = web.add("Olu", "operator")
    [group] = web.call(f"/{NAME}")[1]["quarantine"]
    assert web.api(f"connections/{NAME}/records?stream=users&error={quote(group['error'])}", session=olu)[0] == 200
    seen = web.api("people")[1]
    assert (seen["activity"][0]["by"], seen["activity"][0]["action"]) == ("Olu", f"opened quarantined records of users in {NAME}")
    assert seen["log_problem"] is None and "SECRETVALUE" not in json.dumps(seen)
    assert [c["id"] for c in web.call("")[1]] == [NAME], "the console's own directory is not a connection"


def test_with_an_https_address_other_machines_may_connect_under_that_name_only(tmp_path):
    server = console.serve(tmp_path, 0, "https://Gate.example.com/")
    try:
        assert server.server_address[0] == "0.0.0.0" and server.address == "https://Gate.example.com"
        assert server.hosts == {"127.0.0.1", "localhost", "gate.example.com"}
    finally:
        server.server_close()
    for url in ("http://gate.example.com", "gate.example.com", "https://", "https://gate.example.com/path", "https://a:b@gate.example.com"):
        with pytest.raises(StoreError):
            console.serve(tmp_path, 0, url)
    server = console.serve(tmp_path, 0)
    assert server.server_address[0] == "127.0.0.1"
    server.server_close()


def test_a_foreign_host_name_is_refused(web):
    assert web.raw("GET", "/", Host="evil.example:8700")[0].status == 403
    assert web.raw("GET", "/api/connections", Host="evil.example")[0].status == 403


def test_the_page_may_run_only_its_own_script(web):
    first, page = web.raw("GET", "/")
    policy = first.getheader("Content-Security-Policy")
    nonce = policy.split("script-src 'nonce-")[1].split("'")[0]
    assert "default-src 'none'" in policy and "unsafe" not in policy and "NONCE" not in page
    assert page.count(f'nonce="{nonce}"') == 2
    assert web.raw("GET", "/")[0].getheader("Content-Security-Policy") != policy
    assert "innerHTML" not in page and "http://" not in page.replace("http://www.w3.org/2000/svg", "")


def test_paths_outside_the_root_and_settings_stay_hidden(web):
    web.syncs(GOOD)
    outside = web.root.parent / "outside"
    outside.mkdir()
    (outside / "receipts.jsonl").write_text((web.root / NAME / "receipts.jsonl").read_text())
    (web.root / "alerts.json").write_text(json.dumps({"slack": {"webhook_url": "https://x/SECRETPATH"}, "names": {NAME: "Orders"}}))
    for name in ("../outside", "%2e%2e%2foutside", "..", "alerts.json"):
        assert web.call(f"/{name}")[0] == 404
    listed = web.call("")[1]
    assert listed[0]["title"] == "Orders" and "SECRETPATH" not in json.dumps([listed, web.call(f"/{NAME}")])


def test_made_up_names_are_replaced_by_the_streams(web):
    web.syncs(GOOD)
    (web.root / NAME).rename(web.root / "auto-1f2e3d4c5b6a7980")
    assert web.call("")[1][0]["title"] == "users (1f2e3d)"
    run = {"kind": "run", "streams": dict.fromkeys(["orders", "users", "items"])}
    assert console.readable("auto-1f2e3d4c5b6a7980", [run]) == "orders, users and 1 more (1f2e3d)"


def test_a_damaged_connection_does_not_hide_the_others(web):
    web.syncs(GOOD)
    (web.root / "broken").mkdir()
    (web.root / "broken" / "receipts.jsonl").write_text("{")
    assert {c["id"]: c["state"] for c in web.call("")[1]} == {NAME: "passed", "broken": "unreadable"}
    log = web.root / NAME / "receipts.jsonl"
    log.write_text(log.read_text().replace('"received":100', '"received":999'))
    assert web.call(f"/{NAME}")[1]["log_problem"] == "receipt 1 was altered"


@pytest.mark.parametrize("body", [[], {}, {"stream": 1, "reason": "r"}, {"stream": "users", "field": 5, "reason": "r"}])
def test_malformed_requests_are_refused(web, body):
    web.syncs(GOOD)
    assert web.call(f"/{NAME}/accept", body)[0] == 400


RENAMED = [json.loads(json.dumps(m).replace('"email"', '"mail"')) for m in GOOD]


def test_a_person_approves_what_an_agent_suggests_and_the_data_is_repaired(web):
    web.syncs(GOOD, GOOD, GOOD, RENAMED)
    tools = agent.Agent(web.root, "Helper")
    tools.propose_decision(NAME, "users", "rename", "same values as before", "email", "mail")
    [p] = web.call(f"/{NAME}")[1]["proposals"]
    assert (p["by"], p["rename"], p["reason"]) == ("Helper (agent)", "mail", "same values as before")
    body = {"stream": "users", "field": "email", "action": "rename", "rename": "mail", "reason": "checked with the source team"}
    assert web.call(f"/{NAME}/accept", {**body, "rename": "id"})[0] == 409, "only a field that the gate itself suspects"
    code, view = web.call(f"/{NAME}/accept", body)
    assert (code, view["state"], view["proposals"], view["renames"][0]["rename"]) == (200, "accepted", [], "mail")
    assert web.syncs(RENAMED) == [0]
    landed = [json.loads(line) for line in web.image.landed.read_text().splitlines()]
    assert landed[0]["record"]["data"]["email"] == "a@b.c"
    assert web.call(f"/{NAME}")[1]["streams"][0]["renamed"] == {"mail to email": 100}
    undo = {"stream": "users", "rename": "mail", "reason": "source went back"}
    assert web.call(f"/{NAME}/undo-rename", {**undo, "reason": ""})[0] == 400
    assert web.call(f"/{NAME}/undo-rename", undo)[1]["renames"] == []
    assert web.syncs(RENAMED) == [3]


def test_viewers_can_neither_reject_nor_undo(web):
    web.syncs(GOOD, GOOD, GOOD, RENAMED)
    agent.Agent(web.root, "Helper").propose_decision(NAME, "users", "accept", "no longer sent", "email")
    viewer = web.add("Vera", "viewer")
    for path, body in (("proposals/proposal-1/reject", {}), ("undo-rename", {}), ("accept", {})):
        assert web.api(f"connections/{NAME}/{path}", body, session=viewer)[0] == 403
    assert web.call(f"/{NAME}/proposals/proposal-1/reject", {})[1]["proposals"] == []


def test_the_console_shows_observed_syncs_and_failed_destinations(web):
    web.syncs(GOOD, GOOD, GOOD)
    web.image.write(EMPTY, PIPELINE_GATE_MODE="observe")
    view = web.call(f"/{NAME}")[1]
    assert (view["state"], view["mode"], view["streams"][0]["findings"][0]["actions"]) == ("observed", "observe", ["accept"])
    assert accept(web)[1]["state"] == "accepted"
    web.image.script.write_text("import sys; sys.stdin.read(); sys.exit(1)")
    web.syncs(GOOD)
    assert web.call("")[1][0]["state"] == "destination_failed"
