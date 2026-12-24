"""Tells people about a sync through Slack and email, and other systems through a signed webhook.

An alert must never change the outcome of a sync, so every problem here ends in a log line. Alerts name streams, fields and counts,
never record values.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import shlex
import smtplib
import ssl
import time
import urllib.error
import urllib.request
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable, Optional
from urllib.parse import urlsplit

from pipeline_gate.contract import ContractError
from pipeline_gate.ledger import ACCEPTABLE, STOPS
from pipeline_gate.store import Store, canonical


TIMEOUT = 10
TITLES = {
    "blocked": "Sync blocked",
    "observed": "Sync delivered, but would have been blocked",
    "quarantined": "Sync passed, some records quarantined",
    "warning": "Sync passed with a warning",
    "recovered": "Sync is passing again",
}
SEVERITIES = {"block": "blocked", "observe": "observed", "quarantine": "quarantined", "warn": "warning"}
SETTINGS = {"slack", "email", "webhook", "on", "repeat_hours", "names"}
EMAIL_SETTINGS = {"host", "port", "security", "username", "password", "from", "to"}
PORTS = {"starttls": 587, "tls": 465, "none": 25}
# The packaged executable looks for certificates where Debian keeps them, but destination images use several distributions.
CERTIFICATES = ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem")


def load(path: Path) -> dict[str, Any]:
    """Reads and checks the settings. Errors never quote a value, because the file holds credentials."""

    def need(ok: Any, problem: str) -> None:
        if not ok:
            raise ContractError(f"{path}: {problem}")

    try:
        settings = json.loads(path.read_text())
    except OSError as e:
        raise ContractError(f"cannot read {path}: {e.strerror}") from None
    except ValueError:
        raise ContractError(f"{path} is not valid JSON") from None
    need(isinstance(settings, dict), "expected a JSON object")
    need(not set(settings) - SETTINGS, f"unknown setting; use {', '.join(sorted(SETTINGS))}")
    need({"slack", "email", "webhook"} & set(settings), "needs slack, email or webhook")
    events = settings.setdefault("on", list(TITLES))
    need(isinstance(events, list) and all(e in list(TITLES) for e in events), f"'on' must be a list of {', '.join(TITLES)}")
    hours = settings.setdefault("repeat_hours", 24)
    need(isinstance(hours, (int, float)) and not isinstance(hours, bool) and hours >= 0, "repeat_hours must be a number, 0 or more")
    names = settings.setdefault("names", {})
    need(isinstance(names, dict) and all(isinstance(n, str) for n in names.values()), "names must map directory names to text")

    def is_address(url: Any) -> bool:
        return isinstance(url, str) and urlsplit(url).scheme in ("http", "https") and bool(urlsplit(url).hostname)

    if "slack" in settings:
        slack = settings["slack"]
        need(isinstance(slack, dict) and set(slack) == {"webhook_url"}, "slack takes exactly one setting, webhook_url")
        need(is_address(slack["webhook_url"]), "webhook_url is not a web address")
    if "webhook" in settings:
        hook = settings["webhook"]
        need(isinstance(hook, dict) and set(hook) == {"url", "secret"}, "webhook takes exactly two settings, url and secret")
        need(is_address(hook["url"]), "webhook url is not a web address")
        need(isinstance(hook["secret"], str) and len(hook["secret"]) >= 16, "webhook secret must have at least 16 characters")
    if "email" in settings:
        email = settings["email"]
        need(isinstance(email, dict) and not set(email) - EMAIL_SETTINGS, f"email takes only {', '.join(sorted(EMAIL_SETTINGS))}")
        if isinstance(email.get("to"), str):
            email["to"] = [email["to"]]
        need(all(isinstance(email.get(k), str) and email[k] for k in ("host", "from")), "email needs host, from and to")
        need(isinstance(email.get("to"), list) and email["to"], "email needs host, from and to")
        addresses = [email["from"], *email["to"]]
        need(all(isinstance(a, str) and "@" in a and a.isprintable() for a in addresses), "email has an address that is not valid")
        need(email.setdefault("security", "starttls") in list(PORTS), f"email security must be one of {', '.join(PORTS)}")
        port = email.setdefault("port", PORTS[email["security"]])
        need(isinstance(port, int) and not isinstance(port, bool) and 0 < port < 65536, "email port is not valid")
        need(("username" in email) == ("password" in email), "email needs both username and password, or neither")
        need(email["security"] != "none" or "password" not in email, "email would send the password unencrypted; use starttls or tls")
    return settings


def classify(receipt: dict[str, Any]) -> Optional[str]:
    found = {SEVERITIES[f["severity"]] for s in receipt["streams"].values() for f in s["findings"]}
    return next((event for event in TITLES if event in found), None)


def fingerprint(receipt: dict[str, Any]) -> list[list[str]]:
    """What is wrong, without counts, so that the same problem in the next sync is recognised."""
    found = {(key, f["severity"], f["check"]) for key, s in receipt["streams"].items() for f in s["findings"]}
    return [list(item) for item in sorted(found)]


def describe(
    event: str, receipt: dict[str, Any], name: str, context: list[str], directory: Optional[Path], unblocked: bool
) -> tuple[str, str]:
    lines = list(context)
    if unblocked:
        lines.append("The sync is no longer blocked.")
    for key, s in receipt["streams"].items():
        for f in s["findings"]:
            # The same error is found once for each checkpoint. The totals below give the number of records.
            detail = f["detail"].rsplit(" (", 1)[0] if f["severity"] == "quarantine" else f["detail"]
            line = f"- {key}: {detail} ({SEVERITIES[f['severity']]})"
            if line not in lines:
                lines.append(line)
    totals = {k: sum(s[k] for s in receipt["streams"].values()) for k in ("delivered", "quarantined", "withheld")}
    lines.append(f"Records: {totals['delivered']} delivered, {totals['quarantined']} quarantined, {totals['withheld']} held back.")
    if event in ("blocked", "observed"):
        if event == "observed":
            lines.append("The gate is in observe mode, so everything was delivered as it came.")
        if totals["withheld"]:
            lines.append("The source will send the records that were held back again.")
        for key, s in receipt["streams"].items():
            for f in s["findings"]:
                if not directory or f["severity"] not in STOPS or f["check"] not in ACCEPTABLE:
                    continue
                field = f.get("field")
                command = ["pipeline-gate", "accept", "--state-dir", str(directory), "--stream", key]
                command += [*(["--field", field] if field else []), "--reason", "why it is right"]
                what = f"{key}.{field}" if field else key
                hints = [f"If the change to {what} is intended: {shlex.join(command)}"]
                if f["check"] == "sensitive_data":
                    hints = [f"If {what} may hold this: {shlex.join([*command, '--allow-sensitive'])}"]
                for new in f.get("candidates", []):
                    hints.append(f"If {new} is the new name of {what}, load it as {field}: {shlex.join([*command, '--rename-from', new])}")
                lines += [line for line in hints if line not in lines]
    elif totals["quarantined"] and directory:
        lines.append(f"Quarantined records are in {directory / 'quarantine.jsonl'}")
    return f"{TITLES[event]}: {name}", "\n".join(lines)


def tls() -> ssl.SSLContext:
    context = ssl.create_default_context()
    if not context.cert_store_stats()["x509_ca"]:
        for path in CERTIFICATES:
            if os.path.exists(path):
                context.load_verify_locations(path)
                break
    return context


def post_slack(settings: dict[str, Any], title: str, text: str, _: dict[str, Any]) -> None:
    # Stream and field names come from the source, and Slack would act on markup in them, such as <!channel>.
    safe = f"*{title}*\n{text}".replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    request = urllib.request.Request(settings["webhook_url"], canonical({"text": safe}), {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=TIMEOUT, context=tls()) as response:
        response.read(100)


def post_webhook(settings: dict[str, Any], title: str, text: str, facts: dict[str, Any]) -> None:
    """The signature covers the time and the body, so that the receiver can refuse forged messages and old ones sent again."""
    body, at = canonical({**facts, "title": title, "text": text}), str(int(time.time()))
    signature = hmac.new(settings["secret"].encode(), at.encode() + b"." + body, hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json", "Pipeline-Gate-Signature": f"t={at},v1={signature}"}
    request = urllib.request.Request(settings["url"], body, headers)
    with urllib.request.urlopen(request, timeout=TIMEOUT, context=tls()) as response:
        response.read(100)


def facts_of(event: str, receipt: dict[str, Any], name: str, context: list[str]) -> dict[str, Any]:
    kept = ("received", "delivered", "quarantined", "withheld", "findings")
    return {
        "event": event,
        "connection": name,
        "context": context,
        "run_id": receipt["run_id"],
        "receipt": receipt["hash"],
        "started_at": receipt["started_at"],
        "finished_at": receipt["finished_at"],
        "streams": {key: {k: s[k] for k in kept} for key, s in receipt["streams"].items()},
    }


def send_email(settings: dict[str, Any], title: str, text: str, _: dict[str, Any]) -> None:
    message = EmailMessage()
    message["Subject"] = "[Pipeline Gate] " + " ".join(title.split())
    message["From"], message["To"] = settings["from"], ", ".join(settings["to"])
    message.set_content(text)
    where = (settings["host"], settings["port"])
    if settings["security"] == "tls":
        server: smtplib.SMTP = smtplib.SMTP_SSL(*where, timeout=TIMEOUT, context=tls())
    else:
        server = smtplib.SMTP(*where, timeout=TIMEOUT)
    with server:
        if settings["security"] == "starttls":
            server.starttls(context=tls())
        if "username" in settings:
            server.login(settings["username"], settings["password"])
        refused = server.send_message(message)
    if refused:
        raise smtplib.SMTPRecipientsRefused(refused)


Channel = Callable[[dict[str, Any], str, str, dict[str, Any]], None]
CHANNELS: dict[str, Channel] = {"slack": post_slack, "email": send_email, "webhook": post_webhook}


def reason(error: Exception) -> str:
    """Why a message could not be sent, without the webhook address or anything a mail server quotes back."""
    if isinstance(error, urllib.error.HTTPError):
        return f"the server answered {error.code}"
    if isinstance(error, smtplib.SMTPResponseException):
        return f"the mail server answered {error.smtp_code}"
    if isinstance(error, smtplib.SMTPRecipientsRefused):
        return "the mail server refused a recipient"
    cause = error.reason if isinstance(error, urllib.error.URLError) else error
    if isinstance(cause, OSError) and cause.strerror:
        return cause.strerror
    return type(cause).__name__


def deliver(settings: dict[str, Any], channel: str, title: str, text: str, facts: dict[str, Any]) -> Optional[str]:
    """Returns the problem, or None once the message has been handed over."""
    try:
        CHANNELS[channel](settings[channel], title, text, facts)
    except Exception as e:  # noqa: BLE001 - whatever goes wrong with an alert, the sync goes on
        return reason(e)
    return None


def notify(
    settings: dict[str, Any], store: Optional[Store], receipt: dict[str, Any], name: str, context: list[str], retrying: bool = False
) -> list[str]:
    """Sends what this sync calls for, and returns what could not be sent.

    With `retrying`, a new block is only remembered: the caller tries again by itself, and there is news only if that fails too.
    Without a store nothing is remembered between syncs, so every message is sent at once.
    """
    found, passed, marks = classify(receipt), receipt["verdict"] == "passed", fingerprint(receipt)
    memory = store.load_alerts() if store else {}
    problems = []
    for channel in CHANNELS:
        if channel not in settings:
            continue
        last = memory.get(channel, {})
        was_blocked = last.get("event") == "blocked" and passed
        event = found if found in settings["on"] else None
        if event is None and was_blocked and "recovered" in settings["on"]:
            event = "recovered"
        if event is None:
            if passed:
                memory.pop(channel, None)
            continue
        if retrying and store and event == "blocked" and not last.get("waiting"):
            memory[channel] = {**last, "waiting": True}
            continue
        if passed and last.pop("waiting", False):
            memory[channel] = last
        if event == last.get("event") and marks == last.get("marks") and time.time() - last["at"] < settings["repeat_hours"] * 3600:
            continue
        title, text = describe(event, receipt, name, context, store.directory if store else None, was_blocked and event != "recovered")
        problem = deliver(settings, channel, title, text, facts_of(event, receipt, name, context))
        if problem:
            problems.append(f"the {channel} alert was not sent: {problem}")  # Not remembered, so the next sync tries again.
        elif event == "recovered":
            memory.pop(channel, None)
        else:
            memory[channel] = {"event": event, "marks": marks, "at": time.time()}
    if store:
        store.save_alerts(memory)
    return problems
