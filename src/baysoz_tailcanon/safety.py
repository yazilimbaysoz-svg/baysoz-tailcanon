"""Baysöz Labs <baysozlabs@proton.me> — regex safety for baysoz-tailcanon."""

from __future__ import annotations

import re

from .errors import InputError

_NESTED_QUANTIFIER = re.compile(r"\([^()]*[+*][^()]*\)\s*(?:[+*{]|\{\d+)")
_MAX_PATTERN_LENGTH = 512
_MAX_VALUE_LENGTH = 4096


def compile_safe_regex(pattern: object, path: str) -> re.Pattern[str]:
    """Compile bounded regexes and reject adversarial nested quantifiers."""
    if not isinstance(pattern, str):
        raise InputError(f"{path}: regex pattern must be a string")
    if not pattern:
        raise InputError(f"{path}: empty regex pattern")
    if len(pattern) > _MAX_PATTERN_LENGTH:
        raise InputError(f"{path}: regex pattern exceeds {_MAX_PATTERN_LENGTH} characters")
    if "\x00" in pattern:
        raise InputError(f"{path}: regex pattern contains a null byte")
    if _NESTED_QUANTIFIER.search(pattern):
        raise InputError(f"{path}: nested quantifier rejected (catastrophic backtracking)")
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise InputError(f"{path}: invalid regex {pattern!r}: {exc}") from exc


def check_value_length(value: object, path: str) -> None:
    """Reject oversized attribute strings before regex evaluation."""
    if isinstance(value, str) and len(value) > _MAX_VALUE_LENGTH:
        raise InputError(f"{path}: attribute value exceeds {_MAX_VALUE_LENGTH} characters")
