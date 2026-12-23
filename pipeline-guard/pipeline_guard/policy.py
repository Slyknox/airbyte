"""Policy loading. Unknown keys and bad values are errors, so a typo can never switch a control off."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Any


class PolicyError(ValueError):
    pass


ACTIONS = ("allow", "warn", "quarantine", "block")
PRIVACY_ACTIONS = ("hash", "redact", "drop")


def _build(cls: type, raw: Any, where: str) -> Any:
    if not isinstance(raw, dict):
        raise PolicyError(f"{where} must be an object")
    known = {f.name for f in fields(cls)}
    unknown = sorted(set(raw) - known)
    if unknown:
        raise PolicyError(f"{where}: unknown setting(s) {', '.join(unknown)}")
    return cls(**raw)


def _number(value: Any, where: str) -> None:
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value < float("inf"):
        raise PolicyError(f"{where} must be a finite number of 0 or more")


@dataclass
class Budget:
    max_records_per_run: float | None = None
    max_mb_per_run: float | None = None
    max_records_per_month: float | None = None
    max_cost_per_month: float | None = None
    price_per_million_records: float = 0
    price_per_gb: float = 0

    def __post_init__(self) -> None:
        for f in fields(self):
            _number(getattr(self, f.name), f"budget.{f.name}")
        if self.price_per_million_records is None or self.price_per_gb is None:
            raise PolicyError("budget prices cannot be null")
        if self.max_cost_per_month is not None and not (self.price_per_million_records or self.price_per_gb):
            raise PolicyError("budget.max_cost_per_month needs price_per_million_records or price_per_gb")

    def cost(self, records: int, size: int) -> float:
        return records / 1_000_000 * self.price_per_million_records + size / 1_000_000_000 * self.price_per_gb


@dataclass
class Schema:
    on_unknown_stream: str = "learn"
    on_new_field: str = "warn"
    on_type_change: str = "quarantine"
    on_missing_field: str = "block"
    max_quarantine_ratio: float = 0.01

    def __post_init__(self) -> None:
        if self.on_unknown_stream not in ("learn", "block"):
            raise PolicyError("schema.on_unknown_stream must be learn or block")
        for name in ("on_new_field", "on_type_change"):
            if getattr(self, name) not in ACTIONS:
                raise PolicyError(f"schema.{name} must be one of {', '.join(ACTIONS)}")
        if self.on_missing_field not in ("allow", "warn", "block"):
            raise PolicyError("schema.on_missing_field must be allow, warn or block")
        _number(self.max_quarantine_ratio, "schema.max_quarantine_ratio")
        if self.max_quarantine_ratio is None or self.max_quarantine_ratio > 1:
            raise PolicyError("schema.max_quarantine_ratio must be between 0 and 1")


@dataclass
class Volume:
    min_ratio: float = 0.5
    max_ratio: float | None = None
    min_history: int = 3
    streams: dict[str, dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _number(self.min_ratio, "volume.min_ratio")
        _number(self.max_ratio, "volume.max_ratio")
        if self.min_ratio is None:
            raise PolicyError("volume.min_ratio cannot be null; use 0 to switch it off")
        if isinstance(self.min_history, bool) or not isinstance(self.min_history, int) or self.min_history < 1:
            raise PolicyError("volume.min_history must be a whole number of 1 or more")
        if not isinstance(self.streams, dict):
            raise PolicyError("volume.streams must be an object")
        for name, override in self.streams.items():
            if not isinstance(override, dict) or set(override) - {"min_ratio", "max_ratio"}:
                raise PolicyError(f"volume.streams.{name} accepts only min_ratio and max_ratio")
            for key, value in override.items():
                _number(value, f"volume.streams.{name}.{key}")
            if "min_ratio" in override and override["min_ratio"] is None:
                raise PolicyError(f"volume.streams.{name}.min_ratio cannot be null; use 0 to switch it off")

    def limits(self, stream: str) -> tuple[float, float | None]:
        override = self.streams.get(stream, {})
        return override.get("min_ratio", self.min_ratio), override.get("max_ratio", self.max_ratio)


@dataclass
class Policy:
    connection: str
    budget: Budget = field(default_factory=Budget)
    schema: Schema = field(default_factory=Schema)
    volume: Volume = field(default_factory=Volume)
    # "stream.field" or "*.field" -> hash | redact | drop
    privacy: dict[str, str] = field(default_factory=dict)
    # "verdict" holds checkpoints until a stream passes. "checkpoint" releases them as they arrive.
    state_release: str = "verdict"

    def __post_init__(self) -> None:
        name = self.connection
        if not isinstance(name, str) or not name or not all(c.isalnum() or c in "-_" for c in name):
            raise PolicyError("connection must be a name made of letters, digits, - and _")
        if self.state_release not in ("verdict", "checkpoint"):
            raise PolicyError("state_release must be verdict or checkpoint")
        if not isinstance(self.privacy, dict):
            raise PolicyError("privacy must be an object")
        for key, action in self.privacy.items():
            if "." not in key or action not in PRIVACY_ACTIONS:
                raise PolicyError(f"privacy.{key}: use 'stream.field' or '*.field' with {', '.join(PRIVACY_ACTIONS)}")

    @classmethod
    def from_dict(cls, raw: Any) -> Policy:
        if not isinstance(raw, dict):
            raise PolicyError("policy must be an object")
        raw = dict(raw)
        for name, section in (("budget", Budget), ("schema", Schema), ("volume", Volume)):
            if name in raw:
                raw[name] = _build(section, raw[name], name)
        if "connection" not in raw:
            raise PolicyError("policy needs a connection name")
        return _build(cls, raw, "policy")

    @classmethod
    def load(cls, path: str | Path) -> Policy:
        try:
            return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))
        except OSError as e:
            raise PolicyError(f"cannot read policy: {e}") from e
        except json.JSONDecodeError as e:
            raise PolicyError(f"policy is not valid JSON: {e}") from e
