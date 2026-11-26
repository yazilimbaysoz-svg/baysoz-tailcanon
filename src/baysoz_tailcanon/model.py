"""Baysöz Labs <baysozlabs@proton.me> — domain model for baysoz-tailcanon."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any

DEFAULT_ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"


class Decision(str, Enum):
    """Collector-compatible tail sampling decisions."""

    SAMPLED = "sampled"
    NOT_SAMPLED = "not_sampled"
    DROPPED = "dropped"
    INVERT_SAMPLED = "invert_sampled"
    INVERT_NOT_SAMPLED = "invert_not_sampled"


class Level(str, Enum):
    """SARIF-compatible finding levels."""

    ERROR = "error"
    WARNING = "warning"
    NOTE = "note"


@dataclass(frozen=True)
class Span:
    """Normalized span consumed by the deterministic evaluator."""

    span_id: str
    name: str
    kind: str
    attributes: dict[str, Any] = field(default_factory=dict)
    resource_attributes: dict[str, Any] = field(default_factory=dict)
    status_code: str = "UNSET"
    start_ns: int = 0
    end_ns: int = 0
    arrival_ns: int = 0
    tracestate: str = ""
    flags: int = 0
    events: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True)
class Trace:
    """A trace assembled from normalized spans."""

    trace_id: str
    spans: tuple[Span, ...]

    @property
    def arrival_ns(self) -> int:
        return min((span.arrival_ns for span in self.spans), default=0)

    @property
    def start_ns(self) -> int:
        return min((span.start_ns for span in self.spans), default=0)

    @property
    def end_ns(self) -> int:
        return max((span.end_ns for span in self.spans), default=0)

    @property
    def duration_ms(self) -> float:
        return max(0, self.end_ns - self.start_ns) / 1_000_000

    @property
    def arrival_spread_ns(self) -> int:
        latest = max((span.arrival_ns for span in self.spans), default=0)
        return max(0, latest - self.arrival_ns)

    @property
    def canonical_size_bytes(self) -> int:
        import json

        payload = {
            "trace_id": self.trace_id,
            "spans": [
                {
                    "span_id": span.span_id,
                    "name": span.name,
                    "kind": span.kind,
                    "attributes": span.attributes,
                    "resource_attributes": span.resource_attributes,
                    "status_code": span.status_code,
                    "start_ns": span.start_ns,
                    "end_ns": span.end_ns,
                    "events": list(span.events),
                }
                for span in self.spans
            ],
        }
        return len(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())


@dataclass(frozen=True)
class Finding:
    """A deterministic diagnostic mapped to a SARIF result."""

    rule_id: str
    level: Level
    message: str
    policy_path: str = "configuration"
    detail: str = DEFAULT_ATTRIBUTION


@dataclass(frozen=True)
class EvaluationResult:
    """Outcome of evaluating one trace."""

    trace_id: str
    decision: Decision
    winning_policy: str
    votes: tuple[tuple[str, Decision], ...]
    shard: int
    duration_ms: float
    span_count: int
    canonical_size_bytes: int


@dataclass(frozen=True)
class Summary:
    """Aggregated deterministic evaluation metrics."""

    traces: int
    sampled: int
    dropped: int
    not_sampled: int
    late_spans: int
    effective_sample_rate: float
    policy_votes: dict[str, int] = field(default_factory=dict)
    decisions: tuple[EvaluationResult, ...] = ()
