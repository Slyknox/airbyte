"""Observe mode, renames, limits, and the checks for sensitive data, changed units and repeated keys."""

import io
import json

import pytest
from test_gate import SCHEMA, catalog, checks, h, kinds, rec, state, status  # noqa: F401

from pipeline_gate import signals
from pipeline_gate.contract import ContractError, compile_budget, compile_contract
from pipeline_gate.gate import Gate
from pipeline_gate.store import StoreError


CARD = "4111 1111 1111 1111"
SSN = "219-09-9999"
KEY = "AKIA" + "ABCDEFGHIJKLMNOP"


def sync(records, count=None):
    records = list(records)
    return [*records, state(1, count=len(records) if count is None else count), status("COMPLETE")]


def found(receipt, severity, stream="users"):
    return [(f["check"], f.get("field")) for f in receipt["streams"][stream]["findings"] if f["severity"] == severity]


def renamed(i, **data):
    record = rec(i, **data)
    record["record"]["data"]["mail"] = record["record"]["data"].pop("email")
    return record


# Observe mode


def test_observe_mode_delivers_every_byte_and_says_what_it_would_have_blocked(h):  # noqa: F811
    h.train()
    messages = [*(rec(i, email=None) for i in range(39)), rec("bad"), state(1, count=99), status("COMPLETE")]
    receipt, _ = h.run(messages, observe=True)
    assert h.raw == b"".join(json.dumps(m).encode() + b"\n" for m in messages)
    stream = receipt["streams"]["users"]
    assert (receipt["verdict"], receipt["mode"], stream["blocked"], stream["would_block"]) == ("passed", "observe", False, True)
    assert (stream["delivered"], stream["quarantined"], stream["checkpoints_released"]) == (40, 0, 1)
    assert {c for c, _ in found(receipt, "observe")} == {"record", "source_count", "field_vanished"}
    assert not list(h.store.read_quarantine())


def test_observe_mode_learns_from_good_syncs_only(h):  # noqa: F811
    h.train(observe=True)
    before = h.store.load_baseline()
    h.run(sync(rec(i, email=None) for i in range(40)), observe=True)
    assert len(before["users"]) == 5 and h.store.load_baseline() == before


def test_observe_mode_needs_no_durable_quarantine(h):  # noqa: F811
    receipt, out = h.run(sync([rec("bad")]), observe=True, durable=False)
    assert receipt["streams"]["users"]["delivered"] == 1 and "STATE" in kinds(out)


def test_a_contract_decides_the_mode_and_a_misspelt_one_is_refused():
    with pytest.raises(ContractError, match="mode"):
        compile_contract(catalog("users"), {"mode": "watch"})


# Held syncs


def test_a_held_sync_that_is_blocked_reports_nothing_as_delivered(h):  # noqa: F811
    messages = [*(rec(i, "good") for i in range(99)), rec("bad", "good"), state(1, "good", 100), status("COMPLETE", "good")]
    messages += [rec(1), state(1, count=2), status("COMPLETE")]
    receipt, _ = h.run(messages, catalog("good", "users"), held=True)
    good = receipt["streams"]["good"]
    assert (receipt["verdict"], good["delivered"], good["quarantined"], good["withheld"]) == ("blocked", 0, 0, 100)
    assert (good["checkpoints_released"], good["checkpoints_withheld"], good["bytes"]) == (0, 1, 0)
    assert not list(h.store.read_quarantine()), "the source sends the bad record again, so keeping it would duplicate it"


# Renames


def test_an_approved_rename_loads_new_names_under_the_old_one(h):  # noqa: F811
    h.train()
    receipt, _ = h.run(sync(renamed(i) for i in range(40)))
    [finding] = [f for f in receipt["streams"]["users"]["findings"] if f["severity"] == "block"]
    assert (finding["check"], finding["candidates"]) == ("field_vanished", ["mail"])
    h.store.accept("users", "email", "renamed at the source", "now", "Ana", rename="mail")
    receipt, out = h.run(sync(renamed(i) for i in range(40)))
    data = [m["record"]["data"] for m in out if m["type"] == "RECORD"]
    assert receipt["verdict"] == "passed" and receipt["streams"]["users"]["renamed"] == {"mail to email": 40}
    assert all(d["email"] == "a@b.c" and "mail" not in d for d in data) and receipt["streams"]["users"]["findings"] == []


def test_a_rename_keeps_every_other_value_exactly(h):  # noqa: F811
    h.train()
    h.store.accept("users", "email", "r", "now", "Ana", rename="mail")
    numbers = (
        '"amount": 0.10000000000000000555, "id": 12345678901234567890123, "note": "1.50 \\u00e9 \\"x\\"", "tags": ["1e400"], "n": 1E+2'
    )
    line = '{"type": "RECORD", "record": {"stream": "users", "emitted_at": 1, "data": {"email": null, "mail": "a@b.c", %s}}}' % numbers
    h.run([line.encode()])
    assert numbers in h.raw.decode() and h.raw.count(b'"email": "a@b.c"') == 1 and b'mail": null' not in h.raw


def test_a_rename_never_replaces_a_value_and_stops_when_the_catalog_has_the_new_name(h):  # noqa: F811
    h.train()
    h.store.accept("users", "email", "r", "now", "Ana", rename="mail")
    _, out = h.run([rec(1, mail="new")])
    assert out[0]["record"]["data"]["email"] == "a@b.c" and out[0]["record"]["data"]["mail"] == "new"
    refreshed = json.loads(json.dumps(catalog("users")))
    refreshed["streams"][0]["stream"]["json_schema"]["properties"]["mail"] = {"type": "string"}
    _, out = h.run([renamed(1)], refreshed)
    assert "email" not in out[0]["record"]["data"]


def test_a_rename_can_be_undone_and_both_are_logged(h):  # noqa: F811
    h.train(1)
    h.store.accept("users", "email", "r", "now", "Ana", rename="mail")
    with pytest.raises(StoreError, match="not renamed"):
        h.store.undo_rename("users", "other", "r", "now", "Ana")
    h.store.undo_rename("users", "mail", "source went back", "now", "Ana")
    assert h.store.load_renames() == {}
    assert [r["kind"] for r in h.store.receipts()] == ["run", "accept", "undo_rename"] and h.store.verify_receipts() is None


def test_observe_mode_judges_a_rename_but_does_not_apply_it(h):  # noqa: F811
    h.train()
    h.store.accept("users", "email", "r", "now", "Ana", rename="mail")
    receipt, out = h.run(sync(renamed(i) for i in range(40)), observe=True)
    assert out[0]["record"]["data"]["mail"] == "a@b.c" and not receipt["streams"]["users"].get("would_block")


# Sensitive data


@pytest.mark.parametrize("value, kind", [(CARD, signals.CARDS), (CARD.replace(" ", ""), signals.CARDS), ("378282246310005", signals.CARDS),
                                         (SSN, signals.SSNS), (KEY, signals.SECRETS)])  # fmt: skip
def test_sensitive_data_in_a_new_place_is_found_and_never_quoted(h, value, kind):  # noqa: F811
    receipt, _ = h.run(sync(rec(i, email=f"call me, {value}, thanks") for i in range(5)))
    [finding] = receipt["streams"]["users"]["findings"]
    assert (finding["severity"], finding["check"], finding["field"], finding["detail"]) == (
        "warn",
        "sensitive_data",
        "email",
        f"email contains {kind}",
    )
    assert value not in json.dumps(h.store.receipts()) + json.dumps(h.store.load_baseline())


@pytest.mark.parametrize("value", ["4111 1111 1111 1112", "1234567890123456", "2024-01-02", "000-12-3456", "219-09-99990", "1735000000000",
                                   "550e8400-e29b-41d4-a716-446655440000", "+1 555 010 9999", "0.4111111111111111"])  # fmt: skip
def test_ordinary_values_are_not_taken_for_sensitive_data(h, value):  # noqa: F811
    receipt, _ = h.run(sync(rec(i, email=value) for i in range(50)))
    assert receipt["streams"]["users"]["findings"] == []


def test_identifiers_that_look_like_cards_by_chance_are_not_reported():
    seen = signals.Sensitive()
    for i in range(2000):
        data = {"id": str(4000000000000000 + i * 7)}
        seen.look(json.dumps(data).encode(), data)
    assert seen.lookalikes["id"] == 2000 and not list(seen.confirmed())


def test_everything_the_patterns_find_passes_the_quick_search():
    for text in (CARD, CARD.replace(" ", "-"), CARD.replace(" ", ""), "3782 822463 10005", "3782-822463-10005", "378282246310005", SSN, KEY,
                 "sk_live_" + "a" * 24, "ghp_" + "a" * 36, "github_pat_" + "a" * 60, "xoxb-" + "1" * 24, "-----BEGIN RSA PRIVATE KEY-----"):  # fmt: skip
        data = {"v": text}
        assert any(p.search(text) for p in (signals.CARD, signals.SSN, signals.SECRET)) and signals.hint(json.dumps(data).encode()), text


def test_blocked_sensitive_data_stays_blocked_until_a_person_allows_it(h):  # noqa: F811
    strict = {"policy": {"on_sensitive_data": "block"}}
    leak = sync(rec(i, email=SSN) for i in range(30))
    for _ in range(2):
        receipt, out = h.run(leak, contract=strict)
        assert checks(receipt) == {"sensitive_data"} and "RECORD" not in kinds(out)
    h.store.accept("users", "email", "support tickets", "now", "Ana", sensitive=True)
    assert h.run(leak, contract=strict)[0]["verdict"] == "passed"
    h.store.accept("users", None, "relearn", "now", "Ana")
    assert h.run(leak, contract=strict)[0]["verdict"] == "passed", "relearning a stream does not withdraw what was allowed"
    assert checks(h.run(sync(rec(i, note=SSN) for i in range(30)), contract=strict)[0]) == {"sensitive_data"}, (
        "other fields are not covered"
    )


# Changed units


def test_dollars_that_become_cents_block_a_full_copy_and_warn_on_an_increment(h):  # noqa: F811
    full = catalog("users", mode="overwrite")
    for cat, severity in ((full, "block"), (catalog("users"), "warn")):
        h.store.save_baseline({})
        for _ in range(5):
            h.run(sync(rec(i, amount=10 + i / 7) for i in range(100)), cat)
        assert found(h.run(sync(rec(i, amount=30 + i / 7) for i in range(100)), cat, learn=False)[0], severity) == []
        receipt, _ = h.run(sync(rec(i, amount=(10 + i / 7) * 100) for i in range(100)), cat)
        assert found(receipt, severity) == [("value_shift", "amount")]
        assert "amount is about 100 times larger than usual" in json.dumps(receipt)


def test_a_new_unit_can_be_accepted(h):  # noqa: F811
    full = catalog("users", mode="overwrite")
    h.train(cat=full)
    cents = sync(rec(i, amount=150) for i in range(40))
    assert checks(h.run(cents, full)[0]) == {"value_shift"}
    h.store.accept("users", "amount", "cents now", "now", "Ana")
    assert h.run(cents, full)[0]["verdict"] == "passed"


def test_a_field_that_always_swings_is_not_reported(h):  # noqa: F811
    full = catalog("users", mode="overwrite")
    for size in (1, 90, 2, 70, 1, 80):
        assert h.run(sync(rec(i, amount=size) for i in range(40)), full)[0]["verdict"] == "passed"


def test_the_sample_of_sizes_stays_small_and_even():
    scale = signals.Scale(("n",))
    for i in range(100_000):
        scale.add(i, {"n": i})
    assert len(scale.values["n"]) < 2 * signals.SAMPLES
    assert abs(scale.medians(20)["n"] - 50_000) < 2_000


# Repeated keys


def test_repeated_keys_are_reported_for_full_copies_only(h):  # noqa: F811
    twice = [*(rec(i) for i in range(30)), rec(3), rec(4)]
    receipt, _ = h.run(sync(twice), catalog("users", mode="overwrite"))
    assert found(receipt, "warn") == [("duplicate_key", None)] and "2 of 32 records" in json.dumps(receipt)
    assert found(h.run(sync(twice))[0], "warn") == [], "an incremental sync sends a changed row again"
    strict = {"policy": {"on_duplicate_key": "block"}}
    assert checks(h.run(sync(twice), contract=strict)[0]) == {"duplicate_key"}


def test_keys_are_remembered_up_to_a_limit(monkeypatch):
    monkeypatch.setattr(signals, "MAX_KEYS", 2)
    keys, seen = signals.Keys(), set()
    assert [keys.is_new(seen, (k,)) for k in (1, 2, 3, 3, 1, "1")] == [True, True, True, True, False, True]


# Limits on volume and cost


def test_a_budget_stops_a_runaway_sync_and_counts_what_was_delivered_this_month(h):  # noqa: F811
    budget = compile_budget({"budget": {"max_records_per_month": 100}})
    ten = sync(rec(i) for i in range(40))
    assert [h.run(ten, budget=budget)[0]["verdict"] for _ in range(2)] == ["passed", "passed"]
    receipt, out = h.run(ten, budget=budget)
    assert checks(receipt) == {"budget"} and "RECORD" not in kinds(out) and "STATE" not in kinds(out)
    assert h.store.delivered_in(receipt["started_at"][:7])[0] == 80


def test_a_budget_in_money(h):  # noqa: F811
    budget = compile_budget({"budget": {"max_cost_per_month": 0.05, "price_per_million_records": 1000}})
    assert h.run(sync(rec(i) for i in range(50)), budget=budget)[0]["verdict"] == "passed"
    assert checks(h.run(sync([rec(1)]), budget=budget)[0]) == {"budget"}


@pytest.mark.parametrize(
    "budget", [{}, {"max_records": 1}, {"max_gb_per_run": -1}, {"max_cost_per_month": 5}, {"max_records_per_run": True}, []]
)
def test_a_budget_that_would_do_nothing_is_refused(budget):
    with pytest.raises(ContractError):
        compile_contract(catalog("users"), {"budget": budget})


def test_observe_mode_also_passes_on_what_it_cannot_judge(h):  # noqa: F811
    odd = [rec(1, "other"), state(1, "other"), status("COMPLETE", "other")]
    lines = [json.dumps(m).encode() + b"\n" for m in odd] + [b"stray text\n", b'{"type": "RECORD", "rec\n']
    out = io.BytesIO()
    receipt = Gate(compile_contract(catalog("users"))[0], h.store, out, observe=True).run(lines)
    assert out.getvalue() == b"".join(lines) and receipt["streams"]["users"]["would_block"]
