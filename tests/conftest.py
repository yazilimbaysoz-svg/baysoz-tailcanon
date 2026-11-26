"""Baysöz Labs <baysozlabs@proton.me> — shared adversarial fixtures."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Callable

import pytest
import yaml


@pytest.fixture
def write_yaml(tmp_path: Path) -> Callable[..., str]:
    """Write deterministic YAML fixtures attributed to Baysöz Labs."""

    def _write(document: Any, name: str = "fixture.yaml") -> str:
        path = tmp_path / name
        path.write_text(
            yaml.safe_dump(document, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        return str(path)

    return _write


@pytest.fixture
def collector_config() -> Callable[..., dict[str, Any]]:
    """Create a Collector-shaped tail sampling configuration."""

    def _create(policies: list[dict[str, Any]], **settings: Any) -> dict[str, Any]:
        block = {
            "decision_wait": "10s",
            "num_traces": 10_000,
            "policies": policies,
        }
        block.update(settings)
        return {"processors": {"tail_sampling": block}}

    return _create


@pytest.fixture
def make_trace() -> Callable[..., dict[str, Any]]:
    """Create a normalized trace fixture with strict timing fields."""

    def _create(
        trace_id: str,
        *,
        spans: list[dict[str, Any]] | None = None,
        arrival_ns: int = 1_000_000_000,
    ) -> dict[str, Any]:
        if spans is None:
            spans = [
                {
                    "span_id": f"{trace_id[:14]}01",
                    "name": "GET /checkout",
                    "kind": "SPAN_KIND_SERVER",
                    "status": {"code": "OK"},
                    "start_time_unix_nano": 1_000_000_000,
                    "end_time_unix_nano": 1_100_000_000,
                    "arrival_unix_nano": arrival_ns,
                    "attributes": {"http.route": "/checkout"},
                    "resource_attributes": {"service.name": "checkout"},
                }
            ]
        return {"trace_id": trace_id, "spans": spans}

    return _create
