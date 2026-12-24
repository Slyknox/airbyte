import http.client
import json
import threading
from urllib.parse import quote

import pytest
from test_connector import Image
from test_gate import rec, state, status

from pipeline_gate import console
from pipeline_gate.store import Store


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
        self.key = self.server.key
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def raw(self, method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=10)
        headers = {"X-Console-Key": self.key, **{k.replace("_", "-"): v for k, v in headers.items()}}
        connection.request(method, path, None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        return response, response.read().decode()

    def call(self, path, body=None):
        response, text = self.raw("GET" if body is None else "POST", "/api/connections" + path, body)
        return response.status, json.loads(text)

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
    assert (finding["field"], finding["acceptable"], finding["accepted"]) == ("email", True, False)

    code, view = accept(web)
    assert (code, view["state"], view["log_problem"]) == (200, "accepted", None)
    assert view["decisions"][0]["reason"] == "moved to another table"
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
    assert view["state"] == "blocked" and not view["streams"][0]["findings"][0]["acceptable"]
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


def test_every_call_needs_the_key(web):
    web.syncs(GOOD)
    for method, path in (("GET", ""), ("GET", f"/{NAME}"), ("GET", f"/{NAME}/records?stream=users&error=x"), ("POST", f"/{NAME}/accept")):
        for key in ("", "wrong", "é"):
            response, text = web.raw(method, "/api/connections" + path, {} if method == "POST" else None, X_Console_Key=key)
            assert response.status == 401 and NAME not in text
    page = web.raw("GET", "/", X_Console_Key="")[1]
    assert web.key not in page and NAME not in page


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
