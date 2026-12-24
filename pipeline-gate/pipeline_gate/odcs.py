"""Turns a data contract in the Open Data Contract Standard (https://bitol.io), version 3, into rules for the gate.

Only what can be judged on one record becomes a rule. Everything else is reported, never dropped silently.
"""

from __future__ import annotations

from typing import Any, Iterator, Optional

import yaml

from pipeline_gate.contract import ContractError, compile_contract, stream_key


OPTIONS = {
    "minimum": "min", "maximum": "max", "exclusiveMinimum": "above", "exclusiveMaximum": "below",
    "minLength": "min_length", "maxLength": "max_length", "pattern": "pattern",
}  # fmt: skip
OPERATORS = ("mustBe", "mustNotBe", "mustBeGreaterThan", "mustBeGreaterOrEqualTo", "mustBeLessThan", "mustBeLessOrEqualTo",
             "mustBeBetween", "mustNotBeBetween")  # fmt: skip


def _items(value: Any, where: str) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, dict) for v in value):
        raise ContractError(f"{where} must be a list of objects")
    return value


def _is_zero(check: dict[str, Any]) -> bool:
    return [k for k in OPERATORS if k in check] == ["mustBe"] and check["mustBe"] == 0


def _quality(checks: list[dict[str, Any]], where: str) -> Iterator[tuple[str, Any]]:
    """Yields rules, and what cannot become one as ("", description)."""
    for check in checks:
        metric = check.get("metric") or check.get("rule")
        arguments = check.get("arguments") or {}
        kind = check.get("type") or "library"
        label = metric or check.get("name") or check.get("id") or kind
        if kind == "library" and metric == "nullValues" and _is_zero(check):
            yield "not_null", True
        elif kind == "library" and metric == "invalidValues" and _is_zero(check) and set(arguments) & {"validValues", "pattern"}:
            if "validValues" in arguments:
                yield "enum", arguments["validValues"]
            if "pattern" in arguments:
                yield "pattern", arguments["pattern"]
        elif kind != "text":
            yield "", f"{where}: quality check {label}"


def _rules(prop: dict[str, Any], where: str) -> Iterator[tuple[str, Any]]:
    if prop.get("required") or prop.get("primaryKey"):
        yield "not_null", True
    if prop.get("unique"):
        yield "", f"{where}: unique"
    if prop.get("enum"):
        yield "enum", [e["value"] if isinstance(e, dict) and "value" in e else e for e in prop["enum"]]
    for option, value in (prop.get("logicalTypeOptions") or {}).items():
        limits_number = option in ("minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum")
        if option in OPTIONS and not (limits_number and (not isinstance(value, (int, float)) or isinstance(value, bool))):
            yield OPTIONS[option], value
        else:
            yield "", f"{where}: {option}"
    for nested in ("properties", "items", "map"):
        if prop.get(nested):
            yield "", f"{where}: rules inside {nested}"
    yield from _quality(_items(prop.get("quality"), f"{where}: quality"), where)


def _named(item: dict[str, Any], among: Any) -> Optional[str]:
    return next((n for n in (item.get("name"), item.get("physicalName")) if n in among), None)


def convert(text: str, catalog: Any) -> tuple[dict[str, Any], list[str]]:
    """Returns a contract for the gate, and what the gate cannot enforce."""
    try:
        source = yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise ContractError(f"the data contract is not valid YAML: {e}") from None
    if not isinstance(source, dict) or source.get("kind") != "DataContract" or not str(source.get("apiVersion", "")).startswith("v3."):
        raise ContractError("expected an Open Data Contract Standard document, kind DataContract, apiVersion v3")
    if not isinstance(catalog, dict) or not catalog.get("streams"):
        raise ContractError("catalog has no streams")
    configured = {}
    for s in catalog["streams"]:
        if "stream" not in s:
            raise ContractError("expected a configured catalog (streams[].stream), not a discovered one")
        configured[stream_key(s["stream"]["name"], s["stream"].get("namespace"))] = s["stream"]
    by_name: dict[str, list[str]] = {}
    for key, stream in configured.items():
        for name in {key, stream["name"]}:
            by_name.setdefault(name, []).append(key)

    streams: dict[str, Any] = {}
    left: list[str] = []
    for table in _items(source.get("schema"), "schema"):
        name = _named(table, by_name)
        label = table.get("name") or table.get("physicalName") or "a table without a name"
        if name is None:
            left.append(f"{label}: not in the catalog")
            continue
        if len(by_name[name]) > 1:
            raise ContractError(f"{label}: fits several streams of the catalog: {', '.join(sorted(by_name[name]))}")
        key = by_name[name][0]
        known = (configured[key].get("json_schema") or {}).get("properties", {})
        rules: dict[str, dict[str, Any]] = {}
        left += [what for _, what in _quality(_items(table.get("quality"), f"{label}: quality"), label)]
        for prop in _items(table.get("properties"), f"{label}: properties"):
            field = _named(prop, known)
            where = f"{label}.{prop.get('name') or prop.get('physicalName')}"
            if field is None:
                left.append(f"{where}: not in the catalog")
                continue
            for rule, value in _rules(prop, where):
                if not rule:
                    left.append(value)
                elif rules.setdefault(field, {}).setdefault(rule, value) != value:
                    left.append(f"{where}: a second, different {rule}")
        if rules:
            streams[key] = {"rules": rules}
    contract = {"version": 1, "streams": streams}
    compile_contract(catalog, contract)
    return contract, left
