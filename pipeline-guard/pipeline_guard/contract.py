"""Schema contracts: what each stream is allowed to look like."""

from __future__ import annotations

from typing import Any


ANY = "any"
JSON_TYPES = {"string", "integer", "number", "boolean", "object", "array"}


def type_of(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "integer" if value.is_integer() else "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, dict):
        return "object"
    return "array"


def accepts(types: list[str], value: Any) -> bool:
    if value is None or ANY in types:
        return True
    kind = type_of(value)
    return kind in types or (kind == "integer" and "number" in types)


def _schema_types(prop: Any) -> list[str]:
    declared = prop.get("type") if isinstance(prop, dict) else None
    declared = [declared] if isinstance(declared, str) else declared
    if not isinstance(declared, list):
        return [ANY]
    return sorted(t for t in declared if t in JSON_TYPES) or [ANY]


def stream_key(name: str, namespace: str | None) -> str:
    return f"{namespace}.{name}" if namespace else name


def from_catalog(catalog: dict[str, Any]) -> dict[str, Any]:
    """Build contracts from a discovered or configured Airbyte catalog, or a CATALOG message."""
    catalog = catalog.get("catalog", catalog)
    contracts = {}
    for entry in catalog["streams"]:
        stream = entry.get("stream", entry)
        properties = stream.get("json_schema", {}).get("properties", {})
        keys = entry.get("primary_key") or stream.get("source_defined_primary_key") or []
        contracts[stream_key(stream["name"], stream.get("namespace"))] = {
            "fields": {name: _schema_types(prop) for name, prop in sorted(properties.items())},
            "primary_key": [path[0] for path in keys if len(path) == 1],
        }
    return contracts


def diff(old: dict[str, Any], new: dict[str, Any]) -> list[dict[str, str]]:
    """Compare two sets of contracts. A 'breaking' change can lose or corrupt data downstream."""
    changes = []

    def add(stream: str, field: str, change: str, breaking: bool) -> None:
        changes.append({"stream": stream, "field": field, "change": change, "severity": "breaking" if breaking else "additive"})

    for stream in sorted(set(old) | set(new)):
        if stream not in new:
            add(stream, "", "stream removed", True)
            continue
        if stream not in old:
            add(stream, "", "stream added", False)
            continue
        before, after = old[stream]["fields"], new[stream]["fields"]
        lowered = {name.lower(): name for name in before}
        for name in sorted(set(before) | set(after)):
            if name not in after:
                add(stream, name, "field removed", True)
            elif name not in before:
                twin = lowered.get(name.lower())
                add(stream, name, f"letter case changed from {twin}" if twin else "field added", bool(twin))
            elif before[name] != after[name]:
                add(stream, name, f"type changed from {'/'.join(before[name])} to {'/'.join(after[name])}", True)
        if old[stream]["primary_key"] != new[stream]["primary_key"]:
            add(stream, "", "primary key changed", True)
    return changes


def check_record(contract: dict[str, Any], data: dict[str, Any]) -> list[tuple[str, str]]:
    """Return (kind, field) problems. Kinds: new_field, type_change."""
    problems = []
    declared = contract["fields"]
    for name, value in data.items():
        types = declared.get(name)
        if types is None:
            lowered = name.lower()
            renamed = any(known.lower() == lowered for known in declared)
            # A case-only rename creates a second column or overwrites the first, so it is not additive.
            problems.append(("type_change" if renamed else "new_field", name))
        elif not accepts(types, value):
            problems.append(("type_change", name))
    for name in contract["primary_key"]:
        if data.get(name) is None:
            problems.append(("type_change", name))
    return problems


def widen(fields: dict[str, list[str]], data: dict[str, Any]) -> None:
    """Learn field types from a record."""
    for name, value in data.items():
        types = fields.setdefault(name, [])
        if value is None:
            continue
        kind = type_of(value)
        if kind not in types:
            types.append(kind)
            types.sort()
