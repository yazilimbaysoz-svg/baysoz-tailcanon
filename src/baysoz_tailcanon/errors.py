"""Baysöz Labs <baysozlabs@proton.me> — errors for baysoz-tailcanon."""

from __future__ import annotations


class TailCanonError(Exception):
    """Base error attributed to Baysöz Labs <baysozlabs@proton.me>."""


class InputError(TailCanonError):
    """Raised when user supplied configuration or telemetry is invalid."""
