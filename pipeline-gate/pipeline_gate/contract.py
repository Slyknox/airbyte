"""Compiles a configured catalog plus an optional contract into per-stream validators.

Error text never contains record values: it ends up in receipts and logs, which are read more widely than the data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, fields
from datetime import date, datetime
from typing import Any, Callable, Optional


Check = Callable[[Any], Optional[str]]

POLICY_DEFAULTS: dict[str, Any] = {
    # What to do with a field the catalog does not declare. Destinations drop these silently.
    "on_unknown_field": "warn",
    # A checkpoint whose share of invalid records exceeds this is withheld rather than quarantined piecemeal.
    "max_invalid_rate": 0.05,
    # Rates are not judged on fewer records than this.
    "min_records": 20,
    # A normally populated field losing at least this much of its fill rate withholds the checkpoint.
    "max_fill_drop": 0.5,
    # "auto" blocks for overwrite streams, where a short read replaces good data, and warns for the rest.
    "on_volume_drop": "auto",
    # Numbers this many times larger or smaller than usual suggest a change of unit, such as cents for dollars.
    "max_value_shift": 10,
    "on_value_shift": "auto",
    # Payment card numbers, social security numbers or access keys in a field that has never held them.
    "on_sensitive_data": "warn",
    # The same primary key twice in one full copy. "auto" warns for overwrite streams; elsewhere, repeats are normal.
    "on_duplicate_key": "auto",
    # Many connectors emit dates that do not match their declared format, so this is opt-in.
    "check_formats": False,
}
POLICY_CHOICES = {
    "on_unknown_field": {"ignore", "warn", "quarantine", "block"},
    "on_volume_drop": {"auto", "ignore", "warn", "block"},
    "on_value_shift": {"auto", "ignore", "warn", "block"},
    "on_sensitive_data": {"ignore", "warn", "block"},
    "on_duplicate_key": {"auto", "ignore", "warn", "block"},
}
RULES = {
    "min": "minimum", "max": "maximum", "above": "exclusiveMinimum", "below": "exclusiveMaximum",
    "min_length": "minLength", "max_length": "maxLength", "enum": "enum", "pattern": "pattern",
}  # fmt: skip
RULE_KEYS = {"not_null", *RULES}
MODES = ("enforce", "observe")
IGNORED_KEYWORDS = {"$schema", "$id", "title", "description", "default", "examples", "additionalProperties", "$comment", "readOnly"}
HANDLED_KEYWORDS = {
    "type", "properties", "required", "items", "enum", "const", "format", "anyOf", "oneOf",
    "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "minLength", "maxLength", "pattern",
}  # fmt: skip


class ContractError(ValueError):
    """The catalog or contract is unusable. The gate refuses to start rather than run without a check it was asked for."""


def stream_key(name: str, namespace: Optional[str]) -> str:
    return f"{namespace}.{name}" if namespace else name


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


TYPE_TESTS: dict[str, Callable[[Any], bool]] = {
    "string": lambda v: isinstance(v, str),
    "boolean": lambda v: isinstance(v, bool),
    "integer": lambda v: (isinstance(v, int) and not isinstance(v, bool)) or (isinstance(v, float) and v.is_integer()),
    "number": _is_number,
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "null": lambda v: v is None,
}


def _parses(fn: Callable[[str], Any], v: str) -> bool:
    try:
        fn(v)
        return True
    except ValueError:
        return False


FORMATS: dict[str, Callable[[str], bool]] = {
    "date": lambda v: _parses(date.fromisoformat, v),
    "date-time": lambda v: _parses(datetime.fromisoformat, v),
}


def _regex(pattern: str, where: str) -> re.Pattern[str]:
    try:
        return re.compile(pattern)
    except re.error as e:
        raise ContractError(f"{where}: invalid pattern: {e}") from e


def compile_schema(schema: Any, path: str, formats: bool, skipped: set[str]) -> Optional[Check]:
    """Returns a function giving an error string or None. Null is accepted here; nullability is a contract rule."""
    if schema is True or schema == {}:
        return None
    if not isinstance(schema, dict):
        raise ContractError(f"{path}: schema must be an object")
    for keyword in schema:
        if keyword not in HANDLED_KEYWORDS and keyword not in IGNORED_KEYWORDS and not keyword.startswith(("airbyte_", "x-")):
            skipped.add(f"{path}: {keyword}")

    checks: list[Check] = []
    if "type" in schema:
        types = schema["type"] if isinstance(schema["type"], list) else [schema["type"]]
        unknown = [t for t in types if t not in TYPE_TESTS]
        if unknown:
            raise ContractError(f"{path}: unknown type {unknown}")
        tests = [TYPE_TESTS[t] for t in types if t != "null"]
        label = "/".join(t for t in types if t != "null") or "null"
        only = tests[0] if len(tests) == 1 else None
        if only:
            checks.append(lambda v, t=only: None if t(v) else f"{path}: expected {label}")
        else:
            checks.append(lambda v: None if any(t(v) for t in tests) else f"{path}: expected {label}")
    if "enum" in schema or "const" in schema:
        allowed = schema.get("enum", [schema.get("const")])
        checks.append(lambda v: None if v in allowed else f"{path}: not an allowed value")
    if "pattern" in schema:
        rx = _regex(schema["pattern"], path)
        checks.append(lambda v: f"{path}: does not match pattern" if isinstance(v, str) and not rx.search(v) else None)
    if formats and schema.get("format") in FORMATS:
        fmt, name = FORMATS[schema["format"]], schema["format"]
        checks.append(lambda v: f"{path}: not a valid {name}" if isinstance(v, str) and not fmt(v) else None)
    for keyword, bad, text in (
        ("minimum", lambda v, b: v < b, "below minimum"),
        ("maximum", lambda v, b: v > b, "above maximum"),
        ("exclusiveMinimum", lambda v, b: v <= b, "at or below exclusive minimum"),
        ("exclusiveMaximum", lambda v, b: v >= b, "at or above exclusive maximum"),
    ):
        if _is_number(schema.get(keyword)):
            checks.append(lambda v, b=schema[keyword], f=bad, t=text: f"{path}: {t}" if _is_number(v) and f(v, b) else None)
    if "minLength" in schema:
        checks.append(lambda v, n=schema["minLength"]: f"{path}: too short" if isinstance(v, str) and len(v) < n else None)
    if "maxLength" in schema:
        checks.append(lambda v, n=schema["maxLength"]: f"{path}: too long" if isinstance(v, str) and len(v) > n else None)
    if schema.get("properties") or schema.get("required"):
        checks.append(_object_check(schema, path, formats, skipped))
    if isinstance(schema.get("items"), dict):
        item = compile_schema(schema["items"], f"{path}[]", formats, skipped)
        if item:
            checks.append(lambda v: next((e for i in v if i is not None and (e := item(i))), None) if isinstance(v, list) else None)
    for keyword in ("anyOf", "oneOf"):
        if keyword in schema:
            # oneOf is read as anyOf: connectors use both to list alternatives, and a value matching two of them is not bad data.
            options = [compile_schema(s, path, formats, skipped) for s in schema[keyword]]
            if None not in options:
                checks.append(lambda v, o=options: None if any(c(v) is None for c in o) else f"{path}: matches no declared alternative")

    if not checks:
        return None
    if len(checks) == 1:
        return checks[0]

    def run(v: Any) -> Optional[str]:
        for check in checks:
            error = check(v)
            if error:
                return error
        return None

    return run


def _object_check(schema: dict[str, Any], path: str, formats: bool, skipped: set[str]) -> Check:
    prefix = f"{path}." if path else ""
    compiled = {k: compile_schema(s, prefix + k, formats, skipped) for k, s in schema.get("properties", {}).items()}
    fields = [(k, c) for k, c in compiled.items() if c]
    required = tuple(schema.get("required", ()))

    def run(v: Any) -> Optional[str]:
        if not isinstance(v, dict):
            return None
        for name in required:
            if name not in v:
                return f"{prefix}{name}: required field is missing"
        for name, check in fields:
            value = v.get(name)
            if value is not None:
                error = check(value)
                if error:
                    return error
        return None

    return run


@dataclass
class StreamContract:
    key: str
    sync_mode: str
    policy: dict[str, Any]
    fields: tuple[str, ...]
    validate: Callable[[Any], Optional[str]]
    known: frozenset[str] = field(default_factory=frozenset)
    numeric: tuple[str, ...] = ()
    primary_key: tuple[str, ...] = ()


@dataclass
class Budget:
    """Limits on what one connection may deliver. Months are calendar months in UTC, and sizes are those of the messages as JSON."""

    max_records_per_run: Optional[float] = None
    max_gb_per_run: Optional[float] = None
    max_records_per_month: Optional[float] = None
    max_cost_per_month: Optional[float] = None
    price_per_million_records: float = 0
    price_per_gb: float = 0

    def cost(self, records: int, size: int) -> float:
        return records / 1e6 * self.price_per_million_records + size / 1e9 * self.price_per_gb

    def exceeded(self, records: int, size: int, records_before: int, size_before: int) -> Optional[str]:
        """Says which limit a sync has passed, given what the connection had delivered earlier in the month."""
        if self.max_records_per_run is not None and records > self.max_records_per_run:
            return f"this sync passed its limit of {self.max_records_per_run:,.0f} records"
        if self.max_gb_per_run is not None and size > self.max_gb_per_run * 1e9:
            return f"this sync passed its limit of {self.max_gb_per_run:g} GB"
        if self.max_records_per_month is not None and records_before + records > self.max_records_per_month:
            return f"this connection passed its limit of {self.max_records_per_month:,.0f} records a month"
        if self.max_cost_per_month is not None and self.cost(records_before + records, size_before + size) > self.max_cost_per_month:
            return f"this connection passed its limit of {self.max_cost_per_month:g} a month, by the prices in the contract"
        return None


def compile_budget(contract: Optional[Any]) -> Optional[Budget]:
    raw = (contract or {}).get("budget")
    if raw is None:
        return None
    known = {f.name for f in fields(Budget)}
    if not isinstance(raw, dict) or set(raw) - known:
        raise ContractError(f"budget may only contain {', '.join(sorted(known))}")
    for name, value in raw.items():
        if not _is_number(value) or not 0 <= value < float("inf"):
            raise ContractError(f"budget: {name} must be a number, 0 or more")
    budget = Budget(**raw)
    if not any(name.startswith("max_") for name in raw):
        raise ContractError("budget has no limit")
    if budget.max_cost_per_month is not None and not (budget.price_per_million_records or budget.price_per_gb):
        raise ContractError("budget: max_cost_per_month needs price_per_million_records or price_per_gb")
    return budget


def observing(contract: Optional[Any], default: bool) -> bool:
    """Whether to report only. A connection's own contract wins over the default for the whole image."""
    return contract["mode"] == "observe" if isinstance(contract, dict) and contract.get("mode") in MODES else default


def sync_mode(configured: dict[str, Any]) -> str:
    """The destination sync mode, with replacing syncs always named overwrite.

    Airbyte calls them "append" for destinations that support refreshes. There, a minimum generation above zero is what tells the
    destination to replace the table.
    """
    mode = str(configured.get("destination_sync_mode") or "append")
    if (configured.get("minimum_generation_id") or 0) > 0 and not mode.startswith("overwrite"):
        return "overwrite_dedup" if mode.endswith("dedup") else "overwrite"
    return mode


def _merge_policy(base: dict[str, Any], override: dict[str, Any], where: str) -> dict[str, Any]:
    for name, value in override.items():
        if name not in POLICY_DEFAULTS:
            raise ContractError(f"{where}: unknown setting '{name}'")
        if name in POLICY_CHOICES:
            if value not in POLICY_CHOICES[name]:
                raise ContractError(f"{where}: {name} must be one of {sorted(POLICY_CHOICES[name])}")
        elif name == "check_formats":
            if not isinstance(value, bool):
                raise ContractError(f"{where}: check_formats must be true or false")
        elif name == "min_records":
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ContractError(f"{where}: min_records must be a positive integer")
        elif name == "max_value_shift":
            if not _is_number(value) or not 1 < value < float("inf"):
                raise ContractError(f"{where}: max_value_shift must be a number above 1")
        elif not _is_number(value) or not 0 <= value <= 1:
            raise ContractError(f"{where}: {name} must be between 0 and 1")
    return {**base, **override}


def _primary_key(configured: dict[str, Any]) -> list[list[str]]:
    return configured.get("primary_key") or configured["stream"].get("source_defined_primary_key") or []


def _numeric(schema: Any) -> bool:
    types = schema.get("type") if isinstance(schema, dict) else None
    return bool({"number", "integer"} & set(types if isinstance(types, list) else [types]))


def _build_stream(configured: dict[str, Any], base: dict[str, Any], spec: dict[str, Any], skipped: set[str]) -> StreamContract:
    stream = configured["stream"]
    key = stream_key(stream["name"], stream.get("namespace"))
    unknown = set(spec) - {"policy", "rules"}
    if unknown:
        raise ContractError(f"{key}: unknown contract keys {sorted(unknown)}")
    policy = _merge_policy(base, spec.get("policy", {}), key)
    schema = stream.get("json_schema") or {}
    properties = schema.get("properties", {})
    structural = compile_schema(schema, "", policy["check_formats"], skipped)

    not_null = [path[0] for path in _primary_key(configured) if len(path) == 1]
    rules: list[tuple[str, Check]] = []
    for name, rule in spec.get("rules", {}).items():
        if name not in properties:
            raise ContractError(f"{key}: rule for '{name}', which is not in the catalog")
        if set(rule) - RULE_KEYS:
            raise ContractError(f"{key}.{name}: unknown rule {sorted(set(rule) - RULE_KEYS)}")
        if rule.get("not_null") and name not in not_null:
            not_null.append(name)
        translated = {RULES[k]: v for k, v in rule.items() if k != "not_null"}
        check = compile_schema(translated, name, False, skipped)
        if check:
            rules.append((name, check))

    def validate(data: Any) -> Optional[str]:
        if not isinstance(data, dict):
            return "record data is not an object"
        for name in not_null:
            if data.get(name) is None:
                return f"{name}: must not be null"
        if structural:
            error = structural(data)
            if error:
                return error
        for name, rule_check in rules:
            value = data.get(name)
            if value is not None:
                error = rule_check(value)
                if error:
                    return error
        return None

    # A schema that declares no properties accepts anything, so nothing in it can be "unknown".
    keys = [path[0] for path in _primary_key(configured) if len(path) == 1]
    cursors = {*(configured.get("cursor_field") or []), *(stream.get("default_cursor_field") or [])}
    # Keys and cursors grow by themselves, so their size says nothing.
    numeric = tuple(k for k, s in properties.items() if _numeric(s) and k not in keys and k not in cursors)
    whole_key = tuple(keys) if len(keys) == len(_primary_key(configured)) else ()
    return StreamContract(
        key, sync_mode(configured), policy, tuple(properties), validate, frozenset(properties), numeric=numeric, primary_key=whole_key
    )


def compile_contract(catalog: Any, contract: Optional[Any] = None) -> tuple[dict[str, StreamContract], list[str]]:
    """Returns the stream contracts and the schema keywords that are present but not enforced."""
    contract = contract or {}
    if not isinstance(catalog, dict) or not catalog.get("streams"):
        raise ContractError("catalog has no streams")
    if not isinstance(contract, dict) or set(contract) - {"version", "mode", "policy", "budget", "streams"}:
        raise ContractError("contract may only contain version, mode, policy, budget and streams")
    if contract.get("version", 1) != 1:
        raise ContractError("unsupported contract version")
    if contract.get("mode", "enforce") not in MODES:
        raise ContractError(f"mode must be one of {', '.join(MODES)}")
    compile_budget(contract)
    base = _merge_policy(POLICY_DEFAULTS, contract.get("policy", {}), "policy")
    specs = contract.get("streams", {})
    skipped: set[str] = set()
    streams: dict[str, StreamContract] = {}
    for configured in catalog["streams"]:
        if "stream" not in configured:
            raise ContractError("expected a configured catalog (streams[].stream), not a discovered one")
        key = stream_key(configured["stream"]["name"], configured["stream"].get("namespace"))
        streams[key] = _build_stream(configured, base, specs.get(key, {}), skipped)
    missing = set(specs) - set(streams)
    if missing:
        raise ContractError(f"contract names streams that are not in the catalog: {sorted(missing)}")
    return streams, sorted(skipped)
