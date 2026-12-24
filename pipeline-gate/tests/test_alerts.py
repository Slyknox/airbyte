import hashlib
import hmac
import json
import shlex
import smtplib
import socketserver
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from test_connector import Image
from test_gate import rec, state, status

from pipeline_gate import alerts, cli
from pipeline_gate.contract import ContractError
from pipeline_gate.store import Store


class Slack:
    """A real HTTP server in place of Slack."""

    def __init__(self):
        self.texts, self.answer, self.delay = [], 200, 0
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                time.sleep(outer.delay)
                if outer.answer == 200:
                    outer.texts.append(json.loads(body)["text"])
                self.send_response(outer.answer)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/services/T0/SECRETPATH"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


class Mail:
    """A minimal real SMTP server."""

    def __init__(self, refuse=False):
        self.messages = []
        outer = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                self.wfile.write(b"220 test\r\n")
                while line := self.rfile.readline():
                    verb = line[:4].upper()
                    if verb == b"DATA":
                        self.wfile.write(b"354 go\r\n")
                        data = b""
                        while (part := self.rfile.readline()) != b".\r\n":
                            data += part
                        outer.messages.append(data.decode())
                    if verb == b"RCPT" and refuse:
                        self.wfile.write(b"550 no SECRETPATH here\r\n")
                    else:
                        self.wfile.write(b"221 bye\r\n" if verb == b"QUIT" else b"250 ok\r\n")
                    if verb == b"QUIT":
                        return

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.settings = {"host": "127.0.0.1", "port": self.server.server_address[1], "security": "none", "from": "gate@example.com"}
        self.settings["to"] = ["data@example.com", "ops@example.com"]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def slack():
    s = Slack()
    yield s
    s.server.shutdown()


@pytest.fixture
def gate(tmp_path, slack):
    image = Image(tmp_path)
    root = tmp_path / "volume"
    root.mkdir()
    image.env.pop("PIPELINE_GATE_ALERTS", None)
    image.env |= {"no_proxy": "127.0.0.1", "WORKER_JOB_ID": "42"}

    def configure(**settings):
        (root / "alerts.json").write_text(json.dumps({"slack": {"webhook_url": slack.url}, **settings}))

    configure()
    image.configure = configure
    image.store = root / "11111111-2222"
    return image


GOOD = [*(rec(i) for i in range(100)), state(1, count=100), status("COMPLETE")]
MANY = [*(rec(i, amount="x") for i in range(100)), state(1, count=100), status("COMPLETE")]
LOST = [*(rec(i) for i in range(90)), state(1, count=100), status("COMPLETE")]
INVALID = [*(rec(i) for i in range(99)), rec(99, amount="SECRETVALUE"), state(1, count=100), status("COMPLETE")]


def test_lost_records_are_reported_only_if_the_retry_fails_too(gate, slack):
    for messages in (GOOD, LOST, GOOD, LOST, INVALID):
        gate.write(messages)
    assert [t.splitlines()[0] for t in slack.texts] == ["*Sync passed, some records quarantined: 11111111-2222*"]


def test_a_loss_that_the_retry_repairs_is_not_reported_while_another_block_is_open(gate, slack):
    for messages in (MANY, LOST, GOOD):
        gate.write(messages)
    assert [t.splitlines()[0].split(":")[0] for t in slack.texts] == ["*Sync blocked", "*Sync is passing again"]


def test_the_suggested_command_accepts_the_change(gate, slack):
    for _ in range(5):
        gate.write(GOOD)
    vanished = [*(rec(i, email=None) for i in range(100)), state(1, count=100), status("COMPLETE")]
    assert gate.write(vanished)[0] == 3
    command = slack.texts[0].split("is intended: pipeline-gate ")[1].splitlines()[0]
    assert cli.main(shlex.split(command)) == 0
    assert gate.write(vanished)[0] == 0


def test_an_empty_sync_does_not_promise_records_and_errors_are_listed_once(gate, slack):
    for _ in range(5):
        gate.write(GOOD)
    gate.write([state(1, count=0), status("COMPLETE")])
    assert "again" not in slack.texts[0]
    first = [*(rec(i) for i in range(98)), rec(98, amount="x"), rec(99, amount="x"), state(1, count=100)]
    second = [*(rec(i) for i in range(100, 199)), rec(199, amount="x"), state(2, count=100), status("COMPLETE")]
    gate.write([*first, *second])
    assert slack.texts[1].count("amount: expected") == 1 and "197 delivered, 3 quarantined" in slack.texts[1]


def test_a_repair_does_not_repeat_an_older_warning(gate, slack):
    for messages in (INVALID, LOST, INVALID, LOST, INVALID):
        gate.write(messages)
    assert len(slack.texts) == 1


def test_without_durable_storage_every_block_is_reported_at_once(gate, slack):
    gate.write(LOST, durable=False)
    assert slack.texts[0].startswith("*Sync blocked: a sync*")


def test_one_message_when_blocked_one_when_it_passes_again(gate, slack):
    assert [gate.write(m)[0] for m in (GOOD, LOST, LOST, GOOD, GOOD)] == [0, 3, 3, 0, 0]
    assert len(slack.texts) == 2, slack.texts
    assert slack.texts[0].startswith("*Sync blocked: 11111111-2222*\nAirbyte job: 42\n- users: source reported 100 records")
    assert slack.texts[1].startswith("*Sync is passing again: 11111111-2222*")


def test_quarantine_is_reported_although_airbyte_sees_success_and_values_stay_private(gate, slack):
    assert gate.write(INVALID)[0] == 0
    assert "some records quarantined" in slack.texts[0] and "99 delivered, 1 quarantined" in slack.texts[0]
    assert "SECRETVALUE" not in slack.texts[0]


def test_a_blocked_sync_that_passes_with_quarantine_says_so(gate, slack):
    gate.write(MANY), gate.write(INVALID)
    assert "no longer blocked" in slack.texts[1]


def test_reminder_after_repeat_hours(gate, slack):
    gate.write(MANY)
    path = gate.store / "alerts-sent.json"
    sent = json.loads(path.read_text())
    sent["slack"]["at"] -= 25 * 3600
    path.write_text(json.dumps(sent))
    gate.write(MANY)
    assert len(slack.texts) == 2


def test_chosen_events_and_names(gate, slack):
    gate.configure(on=["blocked"], names={"11111111-2222": "Orders to warehouse"})
    for messages in (INVALID, MANY, GOOD):
        gate.write(messages)
    assert [t.splitlines()[0] for t in slack.texts] == ["*Sync blocked: Orders to warehouse*"]


@pytest.mark.parametrize("messages,code", [(GOOD, 0), (INVALID, 0), (MANY, 3)])
def test_a_failing_alert_changes_nothing_and_is_tried_again(gate, slack, messages, code):
    slack.answer = 500
    result, states, errors, logs = gate.write(messages)
    assert result == code and len(states) == (code == 0) and len(errors) == (code == 3)
    warnings = [m["message"] for m in logs if "alert was" in m["message"]]
    assert warnings == ([] if messages is GOOD else ["pipeline-gate: the slack alert was not sent: the server answered 500"])
    slack.answer = 200
    gate.write(messages)
    assert len(slack.texts) == (messages is not GOOD)


@pytest.mark.parametrize("text", ["{", '{"slack": {"webhook_url": "SECRETPATH"}}', '{"slak": {}}', "[]", '{"slack": {"webhook_url": 5}}'])
def test_broken_settings_do_not_stop_a_sync_or_leak(gate, text):
    (gate.tmp / "volume" / "alerts.json").write_text(text)
    code, states, errors, logs = gate.write(GOOD)
    assert (code, len(states), errors) == (0, 1, [])
    assert [m["level"] for m in logs if "no alerts were sent" in m["message"]] == ["WARN"]
    assert "SECRETPATH" not in json.dumps(logs)


def test_no_alert_when_the_destination_fails(gate, slack):
    gate.write(MANY)
    gate.script.write_text("import sys; sys.stdin.read(); sys.exit(1)")
    assert gate.write(GOOD, mode="overwrite")[0] == 4
    assert len(slack.texts) == 1, "a sync that did not land has not recovered"


def test_slack_markup_from_the_source_is_harmless(gate, slack):
    gate.write([*(rec(i, **{"<!channel>": 1}) for i in range(100)), state(1, count=100), status("COMPLETE")])
    assert "&lt;!channel&gt;" in slack.texts[0] and "<!channel>" not in slack.texts[0]


def test_email_and_slack_are_independent(gate, slack):
    mail = Mail()
    gate.configure(email=mail.settings)
    slack.answer = 500
    gate.write(MANY)
    slack.answer = 200
    gate.write(MANY)
    assert (len(mail.messages), len(slack.texts)) == (1, 1)
    assert "Subject: [Pipeline Gate] Sync blocked: 11111111-2222" in mail.messages[0]
    assert "To: data@example.com, ops@example.com" in mail.messages[0]


def test_command_line(tmp_path, slack, capsys, monkeypatch):
    monkeypatch.setenv("no_proxy", "127.0.0.1")
    path = tmp_path / "a.json"
    path.write_text(json.dumps({"slack": {"webhook_url": slack.url}, "email": Mail(refuse=True).settings}))
    assert cli.main(["test-alerts", "--alerts", str(path)]) == 3
    err = capsys.readouterr().err
    assert "slack: sent" in err and "email: the mail server refused a recipient" in err and "SECRETPATH" not in err


@pytest.mark.parametrize(
    "email",
    [
        {"host": "h", "from": "a@b", "to": []},
        {"host": "h", "from": "a@b", "to": ["x@y\nBcc: z@z"]},
        {"host": "h", "from": "a@b", "to": ["x@y"], "username": "u"},
        {"host": "h", "from": "a@b", "to": ["x@y"], "username": "u", "password": "p", "security": "none"},
        {"host": "h", "from": "a@b", "to": ["x@y"], "security": "ssl"},
    ],
)
def test_unsafe_email_settings_are_refused(tmp_path, email):
    path = tmp_path / "a.json"
    path.write_text(json.dumps({"email": email}))
    with pytest.raises(ContractError):
        alerts.load(path)


def test_errors_do_not_repeat_what_a_server_says():
    assert alerts.reason(smtplib.SMTPAuthenticationError(535, b"bad password p for u")) == "the mail server answered 535"


def test_damaged_memory_of_sent_alerts_is_ignored(tmp_path):
    store = Store(tmp_path)
    store.alerts_path.write_text("{")
    assert store.load_alerts() == {}


def test_a_webhook_is_signed_and_carries_findings_but_no_values(tmp_path):
    received = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            received.append((self.headers["Pipeline-Gate-Signature"], self.rfile.read(int(self.headers["Content-Length"]))))
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    secret = "a secret of the receiver"
    image = Image(tmp_path)
    (tmp_path / "volume").mkdir()
    hook = {"url": f"http://127.0.0.1:{server.server_port}/", "secret": secret}
    (tmp_path / "volume" / "alerts.json").write_text(json.dumps({"webhook": hook}))
    records = [*(rec(i) for i in range(99)), rec(99, amount="SECRETVALUE"), state(1, count=100), status("COMPLETE")]
    assert image.write(records)[0] == 0
    [(signature, body)] = received
    stamp, given = (part.split("=", 1)[1] for part in signature.split(","))
    assert hmac.compare_digest(given, hmac.new(secret.encode(), stamp.encode() + b"." + body, hashlib.sha256).hexdigest())
    message = json.loads(body)
    assert (message["event"], message["streams"]["users"]["quarantined"]) == ("quarantined", 1)
    assert message["receipt"] in {r["hash"] for r in Store(tmp_path / "volume" / "11111111-2222").receipts()}
    assert b"SECRETVALUE" not in body and secret.encode() not in body
    server.shutdown()


@pytest.mark.parametrize(
    "hook", [{"url": "http://x"}, {"url": "ftp://x", "secret": "x" * 16}, {"url": "http://x", "secret": "short"}, "http://x"]
)
def test_a_webhook_without_a_usable_secret_or_address_is_refused(tmp_path, hook):
    (tmp_path / "a.json").write_text(json.dumps({"webhook": hook}))
    with pytest.raises(ContractError, match="webhook"):
        alerts.load(tmp_path / "a.json")


def test_an_observed_problem_is_reported_with_the_command_that_repairs_it(slack, tmp_path):
    image = Image(tmp_path)
    (tmp_path / "volume").mkdir()
    settings = {"slack": {"webhook_url": slack.url}, "names": {"11111111-2222": "Orders"}}
    (tmp_path / "volume" / "alerts.json").write_text(json.dumps(settings))
    good = [*(rec(i) for i in range(100)), state(1, count=100), status("COMPLETE")]
    for _ in range(3):
        image.write(good)
    image.write([json.loads(json.dumps(m).replace('"email"', '"mail"')) for m in good], PIPELINE_GATE_MODE="observe")
    [text] = slack.texts
    assert text.startswith("*Sync delivered, but would have been blocked: Orders*"), "the title names the connection, not the field"
    assert "--field email --reason" in text and "--rename-from mail" in text
