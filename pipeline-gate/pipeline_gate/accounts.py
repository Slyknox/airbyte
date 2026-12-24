"""People who may use the console, what each may do, and a log of what they did.

Nobody ever handles another person's password: an admin hands out a link that works once, and its owner chooses the password.
The file holds only hashes. Anyone who can write to the state volume can change it, as they could the gate's own state.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import unicodedata
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator, Optional

from pipeline_gate.gate import now
from pipeline_gate.store import Store, StoreError, canonical


ROLES = ("viewer", "operator", "admin")  # Each may do everything the ones before it may.
LINK_SECONDS = 7 * 24 * 3600
SESSION_SECONDS = 12 * 3600
MIN_PASSWORD = 12
MAX_PASSWORD = 200
MAX_NAME = 64
ATTEMPTS = 10
ATTEMPT_SECONDS = 15 * 60
SCRYPT = {"n": 2**14, "r": 8, "p": 5, "maxmem": 64 * 1024 * 1024}


class AccountError(Exception):
    pass


class NotSignedIn(AccountError):
    pass


def clean_name(name: Any) -> str:
    name = unicodedata.normalize("NFKC", name).strip() if isinstance(name, str) else ""
    if len(name) > MAX_NAME or not re.fullmatch(r"\w[\w .@+'-]*", name):
        raise AccountError(f"Use a name or an email address of up to {MAX_NAME} characters, starting with a letter or a number.")
    return name


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class Accounts:
    def __init__(self, root: Path) -> None:
        # No connection can have this name, because theirs start with a letter or a number.
        self.store = Store(root / ".console")
        self.path = self.store.directory / "accounts.json"
        self.setup_token = secrets.token_urlsafe(32)
        self.sessions: dict[str, tuple[str, str, float]] = {}
        self.failures: dict[str, list[float]] = {}
        self.hashing = threading.Lock()  # One at a time, so that a flood of sign-ins cannot use up the memory.
        self.memory = threading.Lock()

    # The file

    def load(self) -> dict[str, dict[str, Any]]:
        try:
            return json.loads(self.path.read_text())
        except FileNotFoundError:
            return {}
        except ValueError as e:
            raise StoreError(f"{self.path} is corrupt; restore it, or delete it to set up all accounts again") from e

    @contextmanager
    def change(self) -> Iterator[dict[str, dict[str, Any]]]:
        """The people, for changing. They are saved unless the caller raises."""
        with open(self.store.directory / ".lock", "w") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            people = self.load()
            yield people
            Store._replace(self.path, canonical(people))

    def record(self, by: str, action: str) -> None:
        with open(self.store.directory / ".log-lock", "w") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            self.store.append_receipt({"kind": "activity", "at": now(), "by": by, "action": action})

    # Passwords and sessions

    def hash(self, password: str, salt: str) -> str:
        password = unicodedata.normalize("NFKC", password)  # Keyboards differ in how they send accented letters.
        with self.hashing:
            return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), **SCRYPT).hex()

    def secret(self, password: Any) -> dict[str, str]:
        if not isinstance(password, str) or not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            raise AccountError(f"Use a password of at least {MIN_PASSWORD} characters.")
        salt = secrets.token_hex(16)
        # The stamp ties sessions to this password, so that a new password ends them.
        return {"salt": salt, "hash": self.hash(password, salt), "stamp": secrets.token_hex(16)}

    def check(self, key: str, password: Any) -> dict[str, Any]:
        """The person with this password. Takes as long, and says the same, whether the name or the password is wrong."""
        start = time.time()
        with self.memory:
            self.failures = {k: kept for k, v in self.failures.items() if (kept := [t for t in v if t > start - ATTEMPT_SECONDS])}
            if len(self.failures.get(key, [])) >= ATTEMPTS:
                raise AccountError("Too many wrong passwords. Wait 15 minutes, or ask an admin for a new link.")
            # Counted before the slow part, so that many attempts at once cannot slip through.
            self.failures.setdefault(key, []).append(start)
            last_try = len(self.failures[key]) == ATTEMPTS
        person = self.load().get(key, {})
        known = person.get("secret") or {"salt": "00" * 16, "hash": ""}
        given = password if isinstance(password, str) and len(password) <= MAX_PASSWORD else ""
        if not hmac.compare_digest(self.hash(given, known["salt"]), known["hash"]):
            if last_try and person:
                self.record(person["name"], "was locked out for 15 minutes after too many wrong passwords")
            raise AccountError("The name or the password is wrong.")
        with self.memory:
            self.failures.pop(key, None)
        return person

    def open_session(self, key: str, person: dict[str, Any]) -> dict[str, Any]:
        token, start = secrets.token_urlsafe(32), time.time()
        with self.memory:
            self.sessions = {k: v for k, v in self.sessions.items() if v[2] > start}
            self.sessions[digest(token)] = (key, person["secret"]["stamp"], start + SESSION_SECONDS)
        return {"session": token, "name": person["name"], "role": person["role"]}

    def sign_in(self, name: Any, password: Any) -> dict[str, Any]:
        try:
            key = clean_name(name).casefold()
        except AccountError:
            raise AccountError("The name or the password is wrong.") from None
        person = self.check(key, password)
        self.record(person["name"], "signed in")
        return self.open_session(key, person)

    def sign_out(self, token: str) -> None:
        with self.memory:
            self.sessions.pop(digest(token), None)

    def who(self, token: str) -> dict[str, str]:
        """Reads the file every time, so that removing somebody or changing their role takes effect at once."""
        key, stamp, expires = self.sessions.get(digest(token), ("", "", 0.0))
        person = self.load().get(key)
        if expires < time.time() or not person or (person["secret"] or {}).get("stamp") != stamp:
            raise NotSignedIn("Sign in to continue.")
        return {"name": person["name"], "role": person["role"]}

    def change_password(self, name: str, old: Any, new: Any) -> dict[str, Any]:
        key = name.casefold()
        self.check(key, old)
        secret = self.secret(new)
        with self.change() as people:
            if key not in people:
                raise NotSignedIn("Sign in to continue.")
            people[key]["secret"] = secret
            person = people[key]
        self.record(person["name"], "changed their password")
        return self.open_session(key, person)

    # Links

    def needs_setup(self) -> bool:
        return not self.admins(self.load())

    @staticmethod
    def admins(people: dict[str, dict[str, Any]]) -> list[str]:
        return [k for k, p in people.items() if p["role"] == "admin" and p["secret"]]

    def link(self, name: str, role: Optional[str], by: str, *, new: Optional[bool] = None) -> str:
        """A token with which this person sets a password. An existing password works until then."""
        name = clean_name(name)
        if role is not None and role not in ROLES:
            raise AccountError("Choose a role.")
        token = secrets.token_urlsafe(32)
        with self.change() as people:
            person = people.get(name.casefold())
            if new is True and person:
                raise AccountError(f"{person['name']} already has an account.")
            if new is False and not person:
                raise AccountError(f"{name} has no account.")
            if person and role and role != person["role"]:
                self._keep_an_admin(people, name.casefold())
            person = person or {"name": name, "role": "viewer", "secret": None}
            person["role"] = role or person["role"]
            person["link"] = {"hash": digest(token), "expires": time.time() + LINK_SECONDS}
            people[name.casefold()] = person
        self.record(by, f"created a link for {person['name']} ({person['role']})")
        return token

    def _find(self, people: dict[str, dict[str, Any]], token: Any) -> Optional[str]:
        """The key of the person a link belongs to, or None for the link that creates the first admin."""
        if isinstance(token, str):
            for key, person in people.items():
                link = person.get("link")
                if link and link["expires"] > time.time() and hmac.compare_digest(link["hash"], digest(token)):
                    return key
            if hmac.compare_digest(digest(token), digest(self.setup_token)) and not self.admins(people):
                return None
        raise AccountError("This link has been used, replaced or has expired. Ask an admin for a new one.")

    def describe_link(self, token: Any) -> dict[str, Any]:
        people = self.load()
        key = self._find(people, token)
        return {"name": None, "role": "admin"} if key is None else {"name": people[key]["name"], "role": people[key]["role"]}

    def redeem(self, token: Any, name: Any, password: Any) -> dict[str, Any]:
        self._find(self.load(), token)  # Before the slow part, so that strangers cannot make the server do it.
        secret = self.secret(password)
        with self.change() as people:
            key = self._find(people, token)
            if key is None:
                name = clean_name(name)
                key = name.casefold()
                people[key] = {"name": name, "role": "admin"}
            people[key].update(secret=secret, link=None)
            person = people[key]
        with self.memory:
            self.failures.pop(key, None)
        self.record(person["name"], f"set a password through a link ({person['role']})")
        return self.open_session(key, person)

    # Managing people

    def _keep_an_admin(self, people: dict[str, dict[str, Any]], key: str) -> None:
        if self.admins(people) == [key]:
            raise AccountError(f"{people[key]['name']} is the only admin. Make somebody else an admin first.")

    def people(self) -> list[dict[str, Any]]:
        return [
            {
                "name": p["name"],
                "role": p["role"],
                "active": bool(p["secret"]),
                "link_expires": p["link"]["expires"] * 1000 if p.get("link") else None,
            }
            for _, p in sorted(self.load().items())
        ]

    def set_role(self, name: str, role: Any, by: str) -> None:
        if role not in ROLES:
            raise AccountError("Choose a role.")
        with self.change() as people:
            person = self._existing(people, name)
            if role != "admin":
                self._keep_an_admin(people, name.casefold())
            person["role"] = role
        self.record(by, f"changed the role of {person['name']} to {role}")

    def remove(self, name: str, by: str) -> None:
        with self.change() as people:
            person = self._existing(people, name)
            self._keep_an_admin(people, name.casefold())
            del people[name.casefold()]
        self.record(by, f"removed {person['name']}")

    @staticmethod
    def _existing(people: dict[str, dict[str, Any]], name: str) -> dict[str, Any]:
        if name.casefold() not in people:
            raise AccountError(f"{name} has no account any more.")
        return people[name.casefold()]
