"""Baysöz Labs <baysozlabs@proton.me> — SARIF reporting for baysoz-tailcanon."""

from __future__ import annotations

import json
from typing import Any

from .model import DEFAULT_ATTRIBUTION, Finding, Level, Summary

REPOSITORY_URL = "https://github.com/yazilimbaysoz-svg/baysoz-tailcanon"

_RULES: dict[str, tuple[str, str]] = {
    "TC0001": ("NoCatchAllPolicy", "Traces matching no policy are not sampled."),
    "TC0002": ("ExitSpanLoss", "Drop or not policy can remove client or producer spans."),
    "TC0003": ("RateLimitInflation", "Rate limits are multiplied across replica-shard buckets."),
    "TC0004": ("DeprecatedInvertDecision", "invert_match uses deprecated decision semantics."),
    "TC0005": ("UnreachableDropPolicy", "Drop policy is shadowed by first-match sampling."),
    "TC0006": ("CompositeWithoutCatchAll", "Composite policy lacks trailing always_sample capacity."),
    "TC0007": ("TraceBufferPressure", "Expected in-flight traces exceed num_traces."),
    "TC0008": ("LateSpanDecisionRisk", "Spans arrive after the decision wait window."),
    "TC0009": ("UnknownPolicyType", "Unsupported tail sampling policy type."),
    "TC0010": ("InvalidConfiguration", "Tail sampling configuration is invalid."),
    "TC0011": ("UnsafeRegex", "Regex pattern is unbounded or adversarial."),
    "TC0012": ("OversizedTrace", "Trace exceeds configured maximum size."),
    "TC0013": ("MissingArrivalTimestamp", "Stateful policy requires arrival timestamps."),
    "TC0014": ("DuplicatePolicyName", "Policy names must be unique."),
    "TC0015": ("NegativeSpanDuration", "Span end time precedes start time."),
    "TC0016": ("InvalidTelemetryInput", "Telemetry input failed validation."),
}


def _rule(rule_id: str) -> dict[str, Any]:
    name, description = _RULES.get(rule_id, ("UnclassifiedFinding", "Deterministic conformance finding."))
    return {
        "id": rule_id,
        "name": name,
        "shortDescription": {"text": description},
        "help": {"text": f"{description} Attribution: {DEFAULT_ATTRIBUTION}"},
        "defaultConfiguration": {"level": "warning"},
        "properties": {"attribution": DEFAULT_ATTRIBUTION, "tags": ["security", "observability"]},
    }


def build_sarif(findings: tuple[Finding, ...], version: str) -> dict[str, Any]:
    """Build a deterministic SARIF 2.1.0 document."""
    rule_ids = list(dict.fromkeys(finding.rule_id for finding in findings))
    rules = [_rule(rule_id) for rule_id in rule_ids]
    results: list[dict[str, Any]] = []
    for finding in findings:
        level = {
            Level.ERROR: "error",
            Level.WARNING: "warning",
            Level.NOTE: "note",
        }[finding.level]
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": level,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": "tail-sampling-config"},
                            "region": {"startLine": 1, "startColumn": 1},
                        }
                    }
                ],
                "properties": {
                    "policyPath": finding.policy_path,
                    "detail": finding.detail,
                    "attribution": DEFAULT_ATTRIBUTION,
                },
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-tailcanon",
                        "version": version,
                        "fullName": f"baysoz-tailcanon by {DEFAULT_ATTRIBUTION}",
                        "informationUri": REPOSITORY_URL,
                        "rules": rules,
                    }
                },
                "results": results,
                "properties": {"attribution": DEFAULT_ATTRIBUTION},
            }
        ],
    }


def build_summary(summary: Summary, findings: tuple[Finding, ...]) -> dict[str, Any]:
    """Build a machine-readable evaluation summary."""
    return {
        "attribution": DEFAULT_ATTRIBUTION,
        "tool": "baysoz-tailcanon",
        "counts": {
            "traces": summary.traces,
            "sampled": summary.sampled,
            "dropped": summary.dropped,
            "not_sampled": summary.not_sampled,
            "late_spans": summary.late_spans,
            "findings": len(findings),
            "errors": sum(1 for item in findings if item.level == Level.ERROR),
            "warnings": sum(1 for item in findings if item.level == Level.WARNING),
        },
        "effective_sample_rate": round(summary.effective_sample_rate, 6),
        "policy_votes": dict(sorted(summary.policy_votes.items())),
        "decisions": [
            {
                "trace_id": item.trace_id,
                "decision": item.decision.value,
                "winning_policy": item.winning_policy,
                "shard": item.shard,
                "duration_ms": round(item.duration_ms, 3),
                "span_count": item.span_count,
                "canonical_size_bytes": item.canonical_size_bytes,
            }
            for item in summary.decisions
        ],
    }


def dumps(value: Any) -> str:
    """Serialize a report deterministically."""
    return json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
