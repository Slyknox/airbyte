import json
import stat
import threading

import pytest

from pipeline_gate import accounts as module
from pipeline_gate.accounts import AccountError, Accounts, NotSignedIn
from pipeline_gate.cli import main
from pipeline_gate.store import StoreError


PASSWORD = "correct horse battery"


@pytest.fixture
def people(tmp_path):
    accounts = Accounts(tmp_path)
    accounts.redeem(accounts.setup_token, "Ana", PASSWORD)
    return accounts


def join(accounts, name, role="viewer"):
    return accounts.redeem(accounts.link(name, role, "Ana", new=True), None, PASSWORD)["session"]


def test_the_setup_link_works_only_until_there_is_an_admin(tmp_path):
    accounts = Accounts(tmp_path)
    assert accounts.needs_setup() and accounts.describe_link(accounts.setup_token) == {"name": None, "role": "admin"}
    accounts.link("Vic", "viewer", "command line")
    assert accounts.needs_setup()
    accounts.redeem(accounts.setup_token, "Ana", PASSWORD)
    assert not accounts.needs_setup()
    for token in (accounts.setup_token, Accounts(tmp_path).setup_token):
        with pytest.raises(AccountError):
            accounts.redeem(token, "Eve", PASSWORD)


def test_a_link_works_once_and_a_newer_one_replaces_it(people, monkeypatch):
    old, new = people.link("Bo", "operator", "Ana"), people.link("Bo", None, "Ana")
    with pytest.raises(AccountError):
        people.redeem(old, None, PASSWORD)
    assert people.redeem(new, "Ana", PASSWORD)["name"] == "Bo", "the link decides the name"
    with pytest.raises(AccountError):
        people.redeem(new, None, "another password")
    late = people.link("Bo", None, "Ana")
    monkeypatch.setattr(module.time, "time", lambda start=module.time.time(): start + module.LINK_SECONDS + 1)
    with pytest.raises(AccountError):
        people.describe_link(late)


def test_two_people_cannot_use_the_same_link(people):
    token, results = people.link("Bo", "viewer", "Ana"), []

    def use(password):
        try:
            results.append(people.redeem(token, None, password)["name"])
        except AccountError:
            results.append(None)

    threads = [threading.Thread(target=use, args=(f"password number {i}",)) for i in range(4)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sorted(results, key=str) == ["Bo", None, None, None]


def test_signing_in(people):
    assert people.who(people.sign_in(" ana ", PASSWORD)["session"]) == {"name": "Ana", "role": "admin"}
    messages = set()
    for name, password in (("Ana", "wrong"), ("Nobody", PASSWORD), ("Ana", None), (None, None), ("Ana", "x" * 5000), ("/", "x")):
        with pytest.raises(AccountError) as e:
            people.sign_in(name, password)
        messages.add(str(e.value))
    assert messages == {"The name or the password is wrong."}


def test_an_invited_person_cannot_sign_in_before_choosing_a_password(people):
    people.link("Bo", "admin", "Ana")
    for password in ("", None, PASSWORD):
        with pytest.raises(AccountError):
            people.sign_in("Bo", password)


def test_too_many_wrong_passwords_lock_the_name_until_a_new_link_is_used(people):
    session = join(people, "Bo")
    attempts = [threading.Thread(target=lambda: pytest.raises(AccountError, people.sign_in, "Bo", "wrong")) for _ in range(20)]
    [t.start() for t in attempts]
    [t.join() for t in attempts]
    with pytest.raises(AccountError, match="Too many"):
        people.sign_in("Bo", PASSWORD)
    assert people.who(session) and people.sign_in("Ana", PASSWORD), "others, and people already signed in, are not affected"
    assert sum("locked out" in r["action"] for r in people.store.receipts()) == 1
    people.redeem(people.link("Bo", None, "Ana"), None, PASSWORD)
    assert people.sign_in("Bo", PASSWORD)


def test_removal_and_role_changes_take_effect_at_once(people):
    session = join(people, "Bo", "admin")
    people.set_role("Bo", "viewer", "Ana")
    assert people.who(session)["role"] == "viewer"
    people.remove("Bo", "Ana")
    with pytest.raises(NotSignedIn):
        people.who(session)
    join(people, "Bo")
    with pytest.raises(NotSignedIn):
        people.who(session)


def test_a_new_password_ends_the_old_sessions(people):
    old = people.sign_in("Ana", PASSWORD)["session"]
    with pytest.raises(AccountError):
        people.change_password("Ana", "wrong", "a new password")
    new = people.change_password("Ana", PASSWORD, "a new password")["session"]
    assert people.who(new)
    with pytest.raises(NotSignedIn):
        people.who(old)
    people.sign_out(new)
    with pytest.raises(NotSignedIn):
        people.who(new)


def test_a_session_ends_after_twelve_hours(people, monkeypatch):
    session = people.sign_in("Ana", PASSWORD)["session"]
    monkeypatch.setattr(module.time, "time", lambda start=module.time.time(): start + module.SESSION_SECONDS + 1)
    with pytest.raises(NotSignedIn):
        people.who(session)


def test_there_is_always_an_admin(people):
    people.link("Bo", "admin", "Ana")
    for change in (
        lambda: people.remove("Ana", "Ana"),
        lambda: people.set_role("Ana", "viewer", "Ana"),
        lambda: people.link("Ana", "viewer", "command line"),
    ):
        with pytest.raises(AccountError, match="only admin"):
            change()
    people.set_role("Ana", "admin", "Ana")
    people.redeem(people.link("Bo", None, "Ana"), None, PASSWORD)
    people.remove("Ana", "Bo")
    assert [p["name"] for p in people.people()] == ["Bo"]


def test_names_and_passwords_are_checked(people):
    for name in ("", " ", "a/b", "<b>", "x" * 65, "a\nb", None, 5):
        with pytest.raises(AccountError):
            people.link(name, "viewer", "Ana")
    with pytest.raises(AccountError, match="already has"):
        people.link("ANA", "viewer", "Ana", new=True)
    with pytest.raises(AccountError):
        people.link("Bo", "owner", "Ana")
    token = people.link("José@example.com", "viewer", "Ana")
    for password in ("short", None, "x" * 201):
        with pytest.raises(AccountError, match="at least 12"):
            people.redeem(token, None, password)


def test_no_secret_is_written_down(people):
    token = people.link("Bo", "viewer", "Ana")
    session = people.sign_in("Ana", PASSWORD)["session"]
    files = [f for f in people.store.directory.iterdir() if f.is_file()]
    text = "".join(f.read_text() for f in files)
    assert not any(secret in text for secret in (PASSWORD, token, session, people.setup_token))
    assert stat.S_IMODE(people.path.stat().st_mode) == 0o600 and stat.S_IMODE(people.store.directory.stat().st_mode) == 0o700
    assert "secret" not in json.dumps(people.people())


def test_a_damaged_file_lets_nobody_in(people):
    people.path.write_text("{")
    for attempt in (lambda: people.sign_in("Ana", PASSWORD), lambda: people.redeem(people.setup_token, "Eve", PASSWORD)):
        with pytest.raises(StoreError):
            attempt()


def test_the_command_line_can_let_a_locked_out_admin_back_in(people, tmp_path, capsys):
    args = ["console-link", "--state-root", str(tmp_path), "--name", "ana", "--url", "https://gate.example.com"]
    assert main(args) == 0
    address, token = capsys.readouterr().out.strip().split("/#link=")
    assert address == "https://gate.example.com"
    assert people.redeem(token, None, "a new password")["role"] == "admin"
    assert people.store.receipts()[-2]["by"] == "command line"
    assert main([*args[:-2], "--role", "viewer"]) != 0
