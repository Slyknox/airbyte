"""A web page that shows what the gate decided and why, and lets a person accept an intended change.

There are no user accounts, so it listens only on this machine and asks for a key that is new at every start. The key travels in a
header, never in a cookie, so another website open in the same browser cannot use it.
"""

from __future__ import annotations

import hmac
import json
import secrets
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, unquote, urlsplit

from pipeline_gate.alerts import ACCEPTABLE, classify
from pipeline_gate.gate import now
from pipeline_gate.store import Store, StoreError


PAGE = Path(__file__).with_name("console.html")
RUNS_SHOWN = 30
RECORDS_SHOWN = 20
MAX_BODY = 10_000
TOTALS = ("received", "delivered", "quarantined", "withheld")


class Problem(Exception):
    def __init__(self, status: int, text: str) -> None:
        super().__init__(text)
        self.status = status


def totals(run: dict[str, Any]) -> dict[str, int]:
    return {k: sum(s[k] for s in run["streams"].values()) for k in TOTALS}


def result(run: dict[str, Any]) -> str:
    return run["verdict"] if run["verdict"] != "passed" else classify(run) or "passed"


def is_accepted(finding: dict[str, Any], stream: str, decisions: list[dict[str, Any]]) -> bool:
    if finding["check"] not in ACCEPTABLE:
        return False
    return any(d["stream"] == stream and d["field"] in (None, finding.get("field")) for d in decisions)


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
    last = runs[-1]
    state = result(last)
    since, streak = last["started_at"], 1
    for run in reversed(runs[:-1]):
        if result(run) != state:
            break
        since, streak = run["started_at"], streak + 1
    decisions = [r for r in receipts[receipts.index(last) :] if r["kind"] == "accept"]
    blocks = [(key, f) for key, s in last["streams"].items() for f in s["findings"] if f["severity"] == "block"]
    causes = [(key, f) for key, f in blocks if f["check"] != "shared_checkpoint"]
    if state == "blocked" and causes and all(is_accepted(f, key, decisions) for key, f in causes):
        state = "accepted"
    good = next((r["finished_at"] for r in reversed(runs) if r["verdict"] == "passed"), None)
    view = {"id": name, "title": title, "state": state, "since": since, "streak": streak, "last_sync": last["finished_at"]}
    return {**view, "last_good": good, "totals": totals(last)}


class Console:
    def __init__(self, root: Path) -> None:
        self.root = root

    def titles(self) -> dict[str, str]:
        """Readable names from the alert settings. Nothing else in that file may leave it: it holds passwords."""
        try:
            names = json.loads((self.root / "alerts.json").read_text())["names"]
            return {k: v for k, v in names.items() if isinstance(v, str)}
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return {}

    def names(self) -> list[str]:
        try:
            return sorted(d.name for d in self.root.iterdir() if (d / "receipts.jsonl").is_file())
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
        view["decisions"] = [{k: r[k] for k in ("at", "stream", "field", "reason")} for r in reversed(receipts) if r["kind"] == "accept"][
            :RUNS_SHOWN
        ]
        view["runs"] = [
            {"at": r["started_at"], "result": result(r), "source_error": r["source_error"], **totals(r)}
            for r in reversed(runs[-RUNS_SHOWN:])
        ]
        if runs:
            later = [r for r in receipts[receipts.index(runs[-1]) :] if r["kind"] == "accept"]
            view["streams"] = [
                {
                    "name": key,
                    **{k: s[k] for k in TOTALS},
                    "blocked": s["blocked"],
                    "findings": [
                        {**f, "acceptable": f["check"] in ACCEPTABLE, "accepted": is_accepted(f, key, later)} for f in s["findings"]
                    ],
                }
                for key, s in runs[-1]["streams"].items()
            ]
        groups = Counter((e["stream"], e["error"]) for e in store.read_quarantine())
        view["quarantine"] = [{"stream": s, "error": e, "count": n} for (s, e), n in groups.most_common(50)]
        return view

    def records(self, name: str, stream: str, error: str) -> list[dict[str, Any]]:
        newest: list[dict[str, Any]] = []
        for entry in self.store(name).read_quarantine():
            if (entry["stream"], entry["error"]) == (stream, error):
                newest = [*newest[-RECORDS_SHOWN + 1 :], entry]
        return [{"at": e["at"], "data": json.loads(e["message"])["record"].get("data")} for e in reversed(newest)]

    def accept(self, name: str, body: Any) -> None:
        if not isinstance(body, dict):
            raise Problem(400, "Expected a JSON object.")
        stream, field, reason = body.get("stream"), body.get("field"), body.get("reason")
        if not isinstance(stream, str) or not isinstance(reason, str) or not (field is None or isinstance(field, str)):
            raise Problem(400, "Expected stream, field and reason.")
        if not reason.strip():
            raise Problem(400, "Say why the change is right. The reason is kept in the log.")
        store = self.store(name)
        try:
            with store.lock():
                # Somebody may have accepted it, or another sync may have run, since the page was loaded.
                shown = next((s for s in self.connection(name).get("streams", []) if s["name"] == stream), {"findings": []})
                open_now = [f for f in shown["findings"] if f["severity"] == "block" and f["acceptable"] and not f["accepted"]]
                if not any(f.get("field") == field for f in open_now):
                    raise Problem(409, "This block is not open any more. The page now shows the latest state.")
                store.accept(stream, field, reason.strip(), now())
        except StoreError as e:
            busy = "already using" in str(e)
            raise Problem(409, "A sync is running. Try again when it has finished." if busy else str(e)) from None


class Handler(BaseHTTPRequestHandler):
    server: Server
    server_version, sys_version = "pipeline-gate", ""

    def do_GET(self) -> None:
        self.answer("GET")

    def do_POST(self) -> None:
        self.answer("POST")

    def answer(self, method: str) -> None:
        url = urlsplit(self.path)
        try:
            # A foreign domain name that resolves to this machine must not reach the page.
            if self.headers.get("Host", "").rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):
                raise Problem(403, "Open the console through 127.0.0.1.")
            if method == "GET" and url.path == "/":
                nonce = secrets.token_urlsafe(16)
                return self.send(200, "text/html; charset=utf-8", PAGE.read_text().replace("NONCE", nonce).encode(), nonce)
            if not hmac.compare_digest(self.headers.get("X-Console-Key", "").encode(), self.server.key.encode()):
                raise Problem(401, "The key is missing or old. Open the link that the console printed when it started.")
            self.send(200, "application/json", json.dumps(self.route(method, url.path, parse_qs(url.query))).encode())
        except Problem as e:
            self.send(e.status, "application/json", json.dumps({"error": str(e)}).encode())
        except ValueError:
            self.send(500, "application/json", b'{"error": "The quarantine cannot be read. If a sync is running, try again in a moment."}')
        except (StoreError, OSError) as e:
            self.send(500, "application/json", json.dumps({"error": str(e)}).encode())

    def route(self, method: str, path: str, query: dict[str, list[str]]) -> Any:
        console = self.server.console
        parts = [unquote(p) for p in path.strip("/").split("/")]
        if parts[:2] == ["api", "connections"]:
            if method == "GET" and len(parts) == 2:
                return console.connections()
            if method == "GET" and len(parts) == 3:
                return console.connection(parts[2])
            if method == "GET" and parts[3:] == ["records"]:
                return console.records(parts[2], query.get("stream", [""])[0], query.get("error", [""])[0])
            if method == "POST" and parts[3:] == ["accept"]:
                console.accept(parts[2], self.body())
                return console.connection(parts[2])
        raise Problem(404, "There is nothing at this address.")

    def body(self) -> Any:
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 <= length <= MAX_BODY:
                raise Problem(413, "The request is too long.")
            return json.loads(self.rfile.read(length))
        except ValueError:
            raise Problem(400, "Expected JSON.") from None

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

    def __init__(self, root: Path, port: int) -> None:
        super().__init__(("127.0.0.1", port), Handler)
        self.console, self.key = Console(root), secrets.token_urlsafe(24)
        self.link = f"http://127.0.0.1:{self.server_port}/#key={self.key}"


def serve(root: Path, port: int) -> Server:
    if not root.is_dir():
        raise StoreError(f"{root} is not a directory")
    try:
        return Server(root, port)
    except OSError as e:
        raise StoreError(f"cannot listen on port {port}: {e.strerror}") from None
