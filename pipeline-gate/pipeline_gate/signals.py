"""Signals that a schema cannot express: the size of numbers, sensitive data in new places, and repeated keys.

Findings built from these name fields and kinds, never values.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from statistics import median
from typing import Any, Iterator, Optional


SAMPLES = 1000
MAX_KEYS = 500_000  # About 50 MB. Shared by all streams of a sync.
MIN_SCALE_RUNS = 5

# Looking at every field of every record is slow, so a line is first searched for anything that could match. Searching for fixed text in a
# copy where every digit is a zero is several times faster than an expression that looks for digits.
DIGITS = bytes.maketrans(b"123456789", b"0" * 9)
GITHUB = re.compile(rb"gh[pousr]_")


def hint(line: bytes) -> bool:
    # Written out, because a loop over these costs as much as the searches.
    shape = line.translate(DIGITS)
    return (
        b"000-00-0000" in shape
        or b"000000000000000" in shape
        or b"0000-0000-0000-" in shape
        or b"0000 0000 0000 " in shape
        or b"0000-000000-0" in shape
        or b"0000 000000 0" in shape
        or b"PRIVATE KEY-----" in line
        or b"AKIA" in line
        or b"sk_live_" in line
        or b"github_pat_" in line
        or b"xox" in line
        or GITHUB.search(line) is not None
    )


SSN = re.compile(r"(?<![\d-])(?!000|666|9)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![\d-])")
CARD = re.compile(
    r"(?<![\d.-])(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6(?:011|5\d{2}|4[4-9]\d))([ -]?)\d{4}\1\d{4}\1\d{4}|3[47]\d{2}([ -]?)\d{6}\2\d{5})(?![\d.-])"
)
SECRET = re.compile(
    r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bsk_live_[0-9a-zA-Z]{20,}|\bgh[pousr]_[0-9A-Za-z]{36}"
    r"|\bgithub_pat_[0-9A-Za-z_]{50,}|\bxox[baprs]-[0-9A-Za-z-]{20,}"
)
CARDS, SSNS, SECRETS = "payment card numbers", "US social security numbers", "access keys or private keys"
# One number that looks like a card can be chance. A private key cannot.
ENOUGH = {CARDS: 3, SSNS: 3, SECRETS: 1}


def luhn(digits: str) -> bool:
    total = 0
    for position, digit in enumerate(reversed(digits)):
        value = int(digit) * (1 + position % 2)
        total += value - 9 if value > 9 else value
    return total % 10 == 0


class Sensitive:
    """Counts records by field and kind of sensitive data."""

    def __init__(self) -> None:
        self.found: Counter[tuple[str, str]] = Counter()
        self.lookalikes: Counter[str] = Counter()

    def look(self, line: bytes, data: dict[str, Any]) -> None:
        if not hint(line):
            return
        for name, value in data.items():
            if value is None or isinstance(value, (bool, float)):
                continue
            text = value if isinstance(value, str) else json.dumps(value)
            if SSN.search(text):
                self.found[name, SSNS] += 1
            if SECRET.search(text):
                self.found[name, SECRETS] += 1
            if card := CARD.search(text):
                self.lookalikes[name] += 1
                if luhn(re.sub(r"\D", "", card[0])):
                    self.found[name, CARDS] += 1

    def confirmed(self) -> Iterator[tuple[str, str, int]]:
        for (name, kind), count in sorted(self.found.items()):
            # Every card number passes the Luhn test, but so does one in ten numbers that merely have the right length.
            if count >= ENOUGH[kind] and (kind != CARDS or count > self.lookalikes[name] / 2):
                yield name, kind, count


def known_sensitive(history: list[dict[str, Any]]) -> dict[str, list[str]]:
    """The kinds of sensitive data that each field has held before, or that a person has allowed there."""
    known: dict[str, set[str]] = {}
    for run in history:
        for name, kinds in run.get("sensitive", {}).items():
            known.setdefault(name, set()).update(kinds)
    return {name: sorted(kinds) for name, kinds in known.items()}


class Scale:
    """The typical size of each numeric field, from an even sample of the stream."""

    def __init__(self, fields: tuple[str, ...]) -> None:
        self.values: dict[str, list[float]] = {name: [] for name in fields}
        self.stride = 1

    def add(self, index: int, data: dict[str, Any]) -> None:
        if index % self.stride:
            return
        full = False
        for name, values in self.values.items():
            value = data.get(name)
            if isinstance(value, (int, float)) and not isinstance(value, bool) and value:
                try:
                    size = abs(float(value))
                except OverflowError:
                    continue
                if math.isfinite(size):
                    values.append(size)
                    full = full or len(values) >= 2 * SAMPLES
        if full:
            self.stride *= 2
            self.values = {name: values[::2] for name, values in self.values.items()}

    def medians(self, enough: int) -> dict[str, float]:
        return {name: float(f"{median(values):.4g}") for name, values in self.values.items() if len(values) >= enough}


def scale_shift(history: list[dict[str, Any]], name: str, size: float, limit: float) -> Optional[float]:
    """How many times larger (above 1) or smaller (below 1) a field is than usual, if that is outside what is normal for it."""
    sizes = [run["scale"][name] for run in history if run.get("scale", {}).get(name)]
    if len(sizes) < MIN_SCALE_RUNS or not size:
        return None
    usual = median(sizes)
    ratio = size / usual
    # A field that has moved a lot before has to move further than that.
    normal = max(max(s / usual, usual / s) for s in sizes)
    return ratio if max(ratio, 1 / ratio) >= max(limit, 3 * normal if normal > 2 else 0) else None


def times(ratio: float) -> str:
    size, word = (ratio, "larger") if ratio >= 1 else (1 / ratio, "smaller")
    return f"about {float(f'{size:.2g}'):,.0f} times {word}"


class Keys:
    """Remembers primary keys as 64-bit hashes, up to a limit shared by all streams."""

    def __init__(self) -> None:
        self.room = MAX_KEYS

    def is_new(self, seen: set[int], key: tuple[Any, ...]) -> bool:
        mark = int.from_bytes(hashlib.blake2b(repr(key).encode("utf-8", "surrogatepass"), digest_size=8).digest())
        if mark in seen:
            return False
        if self.room:
            self.room -= 1
            seen.add(mark)
        return True
