"""A web page that shows what the gate decided and why, and lets a person accept an intended change.

People sign in with their own account. It listens only on this machine, unless it is told the https address of a proxy in front of it.
The session travels in a header, never in a cookie, so another website open in the same browser cannot use it.
"""

from __future__ import annotations

import json
import secrets
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Iterator, Optional
from urllib.parse import parse_qs, unquote, urlsplit

from pipeline_gate import ledger, vault
from pipeline_gate.accounts import ROLES, AccountError, Accounts, NotSignedIn
from pipeline_gate.alerts import classify
from pipeline_gate.gate import now
from pipeline_gate.store import Store, StoreError


PAGE = Path(__file__).with_name("console.html")
RUNS_SHOWN = 30
RECORDS_SHOWN = 20
ACTIVITY_SHOWN = 100
MAX_BODY = 10_000
TOTALS = ("received", "delivered", "quarantined", "withheld")


class Problem(Exception):
    def __init__(self, status: int, text: str) -> None:
        super().__init__(text)
        self.status = status


def totals(run: dict[str, Any]) -> dict[str, int]:
    return {k: sum(s[k] for s in run["streams"].values()) for k in TOTALS}


def results(receipts: list[dict[str, Any]]) -> dict[str, str]:
    """How each sync ended, by run. The destination's own result is logged after the gate's."""
    destination = {r["run_id"]: r["succeeded"] for r in receipts if r["kind"] == "destination"}

    def result(run: dict[str, Any]) -> str:
        if run["verdict"] != "passed":
            return run["verdict"]
        if run.get("wrapped") and not destination.get(run["run_id"]):
            return "destination_failed" if run["run_id"] in destination else "unconfirmed"
        return classify(run) or "passed"

    return {r["run_id"]: result(r) for r in receipts if r["kind"] == "run"}


def readable(name: str, receipts: list[dict[str, Any]]) -> str:
    """Inside Airbyte the gate has to make up a name such as auto-1f2e..., which tells people nothing. The streams do."""
    streams = next((list(r["streams"]) for r in reversed(receipts) if r["kind"] == "run"), [])
    if not name.startswith("auto-") or not streams:
        return name
    more = f" and {len(streams) - 2} more" if len(streams) > 2 else ""
    return f"{', '.join(streams[:2])}{more} ({name[5:11]})"


def overview(name: str, title: str, receipts: list[dict[str, Any]]) -> dict[str, Any]:
    """The state of one connection: what its last sync found, and whether somebody has dealt with it since."""
    runs = [r for r in receipts if r["kind"] == "run"]
    if not runs:
        return {"id": name, "title": title, "state": "empty"}
    last, ended = runs[-1], results(receipts)
    state = ended[last["run_id"]]
    since, streak = last["started_at"], 1
    for run in reversed(runs[:-1]):
        if ended[run["run_id"]] != state:
            break
        since, streak = run["started_at"], streak + 1
    later = ledger.after(receipts, last)
    stops = [(key, f) for key, s in last["streams"].items() for f in s["findings"] if f["severity"] in ledger.STOPS]
    causes = [(key, f) for key, f in stops if f["check"] != "shared_checkpoint"]
    settled = all(f["check"] in ledger.ACCEPTABLE and not ledger.is_open(f, key, later) for key, f in causes)
    if state in ("blocked", "observed") and causes and settled:
        state = "accepted"
    good = next((r["finished_at"] for r in reversed(runs) if ended[r["run_id"]] in ("passed", "warning", "quarantined")), None)
    view = {"id": name, "title": title, "state": state, "since": since, "streak": streak, "last_sync": last["finished_at"]}
    return {**view, "last_good": good, "totals": totals(last)}


class Console:
    def __init__(self, root: Path, private_key: Optional[Path]) -> None:
        self.root = root
        self.private_key = private_key  # Read each time it is needed, so that it can be added or replaced without a restart.

    def titles(self) -> dict[str, str]:
        """Readable names from the alert settings. Nothing else in that file may leave it: it holds passwords."""
        try:
            names = json.loads((self.root / "alerts.json").read_text())["names"]
            return {k: v for k, v in names.items() if isinstance(v, str)}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return {}

    def names(self) -> list[str]:
        try:
            return sorted(d.name for d in self.root.iterdir() if d.name[0] != "." and (d / "receipts.jsonl").is_file())
        except OSError as e:
            raise Problem(500, f"Cannot read {self.root}: {e.strerror}") from None

    def store(self, name: str) -> Store:
        if name not in self.names():  # Also keeps the path inside the root.
            raise Problem(404, "This connection does not exist any more.")
        return Store(self.root / name)

    def connections(self) -> list[dict[str, Any]]:
        titles, found = self.titles(), []
        for name in self.names():
            try:
                receipts = self.store(name).receipts()
                found.append(overview(name, titles.get(name) or readable(name, receipts), receipts))
            except (StoreError, OSError) as e:
                found.append({"id": name, "title": titles.get(name, name), "state": "unreadable", "error": str(e)})
        return found

    def connection(self, name: str) -> dict[str, Any]:
        store = self.store(name)
        receipts = store.receipts()
        view = overview(name, self.titles().get(name) or readable(name, receipts), receipts)
        runs = [r for r in receipts if r["kind"] == "run"]
        view["directory"] = str(store.directory.absolute())
        view["log_problem"] = store.verify_receipts()
        view["decisions"] = [
            {k: r.get(k) for k in ("at", "kind", "stream", "field", "check", "rename", "reason", "by")}
            for r in reversed(receipts)
            if r["kind"] in ("accept", "undo_rename")
        ][:RUNS_SHOWN]
        view["renames"] = [
            {"stream": stream, "field": old, "rename": new}
            for stream, renames in sorted(store.load_renames().items())
            for new, old in sorted(renames.items())
        ]
        view["proposals"] = [
            {k: p.get(k) for k in ("id", "at", "by", "stream", "check", "field", "action", "rename", "reason")}
            for p in ledger.open_proposals(receipts)
        ]
        ended = results(receipts)
        view["runs"] = [
            {"at": r["started_at"], "result": ended[r["run_id"]], "source_error": r["source_error"], **totals(r)}
            for r in reversed(runs[-RUNS_SHOWN:])
        ]
        if runs:
            later = ledger.after(receipts, runs[-1])
            view["mode"] = runs[-1].get("mode", "enforce")
            view["streams"] = [
                {
                    "name": key,
                    **{k: s[k] for k in TOTALS},
                    "blocked": s["blocked"],
                    "renamed": s.get("renamed", {}),
                    "findings": [
                        {
                            **f,
                            "actions": ledger.actions(f) if ledger.is_open(f, key, later) else [],
                            "accepted": any(ledger.covers(r, key, f) for r in later),
                        }
                        for f in s["findings"]
                    ],
                }
                for key, s in runs[-1]["streams"].items()
            ]
        groups = Counter((e["stream"], e["error"]) for e in store.read_quarantine())
        view["quarantine"] = [{"stream": s, "error": e, "count": n} for (s, e), n in groups.most_common(50)]
        view["encrypted"] = (self.root / vault.PUBLIC_NAME).exists()
        return view

    def records(self, name: str, stream: str, error: str) -> list[dict[str, Any]]:
        newest: list[dict[str, Any]] = []
        for entry in self.store(name).read_quarantine():
            if (entry["stream"], entry["error"]) == (stream, error):
                newest = [*newest[-RECORDS_SHOWN + 1 :], entry]
        try:
            opened = [vault.unseal(e, self.private_key) for e in reversed(newest)]
        except vault.KeyProblem as e:
            raise Problem(409, str(e)) from None
        return [{"at": e["at"], "data": json.loads(e["message"])["record"].get("data")} for e in opened]

    def accept(self, name: str, body: dict[str, Any], by: str) -> None:
        stream, field, reason = body.get("stream"), body.get("field"), body.get("reason")
        action, rename = body.get("action", "accept"), body.get("rename")
        if not all(isinstance(v, str) for v in (stream, reason, action)) or not all(
            v is None or isinstance(v, str) for v in (field, rename)
        ):
            raise Problem(400, "Expected stream, field, action and reason.")
        assert isinstance(stream, str) and isinstance(reason, str)
        if (action == "rename") != (rename is not None):
            raise Problem(400, "Expected the new name with a rename, and only then.")
        if not reason.strip():
            raise Problem(400, "Say why the change is right. The reason is kept in the log.")
        with self.changing(name) as store:
            # Somebody may have accepted it, or another sync may have run, since the page was loaded.
            try:
                ledger.find(store.receipts(), stream, field, action, rename)
            except StoreError:
                raise Problem(409, "This block is not open any more. The page now shows the latest state.") from None
            store.accept(stream, field, reason.strip(), now(), by, action == "allow_sensitive_data", rename)

    def reject(self, name: str, proposal: str, by: str) -> None:
        with self.changing(name) as store:
            ledger.reject(store, proposal, now(), by)

    def undo_rename(self, name: str, body: dict[str, Any], by: str) -> None:
        stream, rename, reason = body.get("stream"), body.get("rename"), body.get("reason")
        if not isinstance(stream, str) or not isinstance(rename, str) or not isinstance(reason, str) or not reason.strip():
            raise Problem(400, "Say why the rename should end. The reason is kept in the log.")
        with self.changing(name) as store:
            store.undo_rename(stream, rename, reason.strip(), now(), by)

    @contextmanager
    def changing(self, name: str) -> Iterator[Store]:
        store = self.store(name)
        try:
            with store.lock():
                yield store
        except StoreError as e:
            busy = "already using" in str(e)
            raise Problem(409, "A sync is running. Try again when it has finished." if busy else str(e)) from None


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version, sys_version = "pipeline-gate", ""
    timeout = 30

    def do_GET(self) -> None:
        self.answer("GET")

    def do_POST(self) -> None:
        self.answer("POST")

    def answer(self, method: str) -> None:
        url = urlsplit(self.path)
        try:
            # A foreign domain name that resolves to this machine must not reach the page.
            if self.headers.get("Host", "").rsplit(":", 1)[0].lower() not in self.server.hosts:
                raise Problem(403, f"Open the console at {self.server.address}.")
            if method == "GET" and url.path == "/":
                nonce = secrets.token_urlsafe(16)
                return self.send(200, "text/html; charset=utf-8", PAGE.read_text().replace("NONCE", nonce).encode(), nonce)
            parts = [unquote(p) for p in url.path.strip("/").split("/")]
            if parts[0] != "api":
                raise Problem(404, "There is nothing at this address.")
            body = self.body() if method == "POST" else {}
            answer = self.route(method, parts[1:], parse_qs(url.query), body)
            self.send(200, "application/json", json.dumps(answer).encode())
        except Problem as e:
            self.fail(e.status, str(e))
        except NotSignedIn as e:
            self.fail(401, str(e))
        except AccountError as e:
            self.fail(400, str(e))
        except (StoreError, OSError) as e:
            self.fail(500, str(e))

    def route(self, method: str, parts: list[str], query: dict[str, list[str]], body: dict[str, Any]) -> Any:
        accounts, console = self.server.accounts, self.server.console
        token = self.headers.get("X-Console-Session", "")
        # These three are for people who are not signed in.
        match (method, parts):
            case "POST", ["sign-in"]:
                return accounts.sign_in(body.get("name"), body.get("password"))
            case "POST", ["link"]:
                return accounts.describe_link(body.get("link"))
            case "POST", ["link", "use"]:
                return accounts.redeem(body.get("link"), body.get("name"), body.get("password"))
        me = accounts.who(token)
        name, rank = me["name"], ROLES.index(me["role"])

        def only(role: str) -> None:
            if rank < ROLES.index(role):
                raise Problem(403, f"Your role is {me['role']}. This needs the role {role}.")

        match (method, parts):
            case "GET", ["me"]:
                return me
            case "POST", ["sign-out"]:
                return accounts.sign_out(token)
            case "POST", ["password"]:
                return accounts.change_password(name, body.get("old"), body.get("new"))
            case "GET", ["connections"]:
                return console.connections()
            case "GET", ["connections", connection]:
                return console.connection(connection)
            case "GET", ["connections", connection, "records"]:
                only("operator")
                stream, error = query.get("stream", [""])[0], query.get("error", [""])[0]
                records = console.records(connection, stream, error)
                if records:
                    accounts.record(name, f"opened quarantined records of {stream} in {connection}")
                return records
            case "POST", ["connections", connection, "accept"]:
                only("operator")
                console.accept(connection, body, name)
                return console.connection(connection)
            case "POST", ["connections", connection, "proposals", proposal, "reject"]:
                only("operator")
                console.reject(connection, proposal, name)
                return console.connection(connection)
            case "POST", ["connections", connection, "undo-rename"]:
                only("operator")
                console.undo_rename(connection, body, name)
                return console.connection(connection)
        if parts[0] != "people":
            raise Problem(404, "There is nothing at this address.")
        only("admin")
        link = None
        match (method, parts[1:]):
            case "GET", []:
                pass
            case "POST", []:
                link = accounts.link(body.get("name"), body.get("role") or "viewer", name, new=True)
            case "POST", [person, "link"]:
                link = accounts.link(person, None, name, new=False)
            case "POST", [person, "role"]:
                accounts.set_role(person, body.get("role"), name)
            case "POST", [person, "remove"]:
                accounts.remove(person, name)
            case _:
                raise Problem(404, "There is nothing at this address.")
        activity = [{k: r[k] for k in ("at", "by", "action")} for r in reversed(accounts.store.receipts()[-ACTIVITY_SHOWN:])]
        return {"people": accounts.people(), "link": link, "activity": activity, "log_problem": accounts.store.verify_receipts()}

    def body(self) -> dict[str, Any]:
        # Another website can send a form here, but it cannot send JSON without being refused by the browser first.
        if self.headers.get("Content-Type") != "application/json":
            raise Problem(415, "Expected JSON.")
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 <= length <= MAX_BODY:
                raise Problem(413, "The request is too long.")
            body = json.loads(self.rfile.read(length))
            json.dumps(body, ensure_ascii=False).encode()  # Refuses broken text, which could not be stored or hashed.
        except ValueError:
            raise Problem(400, "Expected JSON.") from None
        if not isinstance(body, dict):
            raise Problem(400, "Expected a JSON object.")
        return body

    def fail(self, status: int, text: str) -> None:
        self.send(status, "application/json", json.dumps({"error": text}).encode())

    def send(self, status: int, kind: str, body: bytes, nonce: Optional[str] = None) -> None:
        policy = f"script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; img-src data:; " if nonce else ""
        headers = {
            **{"Content-Type": kind, "Content-Length": str(len(body)), "Cache-Control": "no-store", "Referrer-Policy": "no-referrer"},
            "Content-Security-Policy": f"default-src 'none'; {policy}base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
        }
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: Any) -> None:
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, root: Path, port: int, url: Optional[str], private_key: Optional[Path]) -> None:
        # Checked before anything listens.
        host = urlsplit(address(url, port)).hostname
        self.hosts = {"127.0.0.1", "localhost", host}
        self.console, self.accounts = Console(root, private_key), Accounts(root)
        super().__init__(("0.0.0.0" if url else "127.0.0.1", port), Handler)
        self.address = address(url, self.server_port)


def address(url: Optional[str], port: int) -> str:
    if not url:
        return f"http://127.0.0.1:{port}"
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.path.strip("/") or parts.query or parts.fragment or parts.username:
        raise StoreError("--url must look like https://gate.example.com, because passwords must not travel unencrypted")
    return f"https://{parts.netloc}"


def serve(root: Path, port: int, url: Optional[str] = None, private_key: Optional[Path] = None) -> Server:
    if not root.is_dir():
        raise StoreError(f"{root} is not a directory")
    try:
        return Server(root, port, url, private_key)
    except OSError as e:
        raise StoreError(f"cannot listen on port {port}: {e.strerror}") from None
