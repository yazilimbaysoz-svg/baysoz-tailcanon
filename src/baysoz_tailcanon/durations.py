"""Baysöz Labs <baysozlabs@proton.me> — duration parsing for baysoz-tailcanon."""

from __future__ import annotations

import re

from .errors import InputError

_DURATION_RE = re.compile(r"(?P<value>\d+(?:\.\d+)?)\s*(?P<unit>ns|us|µs|ms|s|m|h)?\Z")
_UNIT_TO_NS = {
    "ns": 1,
    "us": 1_000,
    "µs": 1_000,
    "ms": 1_000_000,
    "s": 1_000_000_000,
    "m": 60_000_000_000,
    "h": 3_600_000_000_000,
}


def duration_to_ns(value: object, path: str) -> int:
    """Convert an OTel duration string or integer to nanoseconds."""
    if isinstance(value, bool):
        raise InputError(f"{path}: boolean is not a duration")
    if isinstance(value, int):
        if value < 0:
            raise InputError(f"{path}: negative duration {value}")
        return value
    if not isinstance(value, str):
        raise InputError(f"{path}: expected duration string, got {type(value).__name__}")
    match = _DURATION_RE.fullmatch(value.strip())
    if match is None:
        raise InputError(f"{path}: invalid duration {value!r}")
    number = float(match.group("value"))
    unit = match.group("unit") or "s"
    result = int(number * _UNIT_TO_NS[unit])
    if result < 0:
        raise InputError(f"{path}: negative duration {value!r}")
    return result
