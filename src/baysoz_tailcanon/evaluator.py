"""Baysöz Labs <baysozlabs@proton.me> — deterministic evaluation engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .model import Decision, EvaluationResult, Finding, Level, Span, Summary, Trace
from .policy import Policy, Settings

_CACHE_LINE = 1_000_000_000.0


@dataclass
class _Bucket:
    tokens: float
    last_ns: float
    capacity: float
    rate: float


@dataclass
class _Context:
    trace: Trace
    now_ns: int
    shard: int
    buckets: dict[tuple[Any, ...], _Bucket] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)


def fnv1a64(value: str) -> int:
    """FNV-1a 64-bit hash matching the Collector default probabilistic policy."""
    result = 0xCBF29CE484222325
    for byte in value.encode("utf-8"):
        result ^= byte
        result = (result * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return result


def shard_for(trace_id: str, num_shards: int) -> int:
    """Route a trace to a stable shard."""
    return fnv1a64(trace_id) % num_shards


def aggregate(decisions: list[Decision]) -> Decision:
    """Apply the documented Collector decision-combination order."""
    if any(item in {Decision.DROPPED, Decision.INVERT_NOT_SAMPLED} for item in decisions):
        return Decision.DROPPED
    if Decision.SAMPLED in decisions:
        return Decision.SAMPLED
    if Decision.INVERT_SAMPLED in decisions and Decision.NOT_SAMPLED not in decisions:
        return Decision.SAMPLED
    return Decision.NOT_SAMPLED


def _inverted(decision: Decision) -> Decision:
    if decision == Decision.SAMPLED:
        return Decision.INVERT_SAMPLED
    if decision == Decision.NOT_SAMPLED:
        return Decision.INVERT_NOT_SAMPLED
    return decision


def _consume(context: _Context, key: tuple[Any, ...], amount: float, sustained: float, capacity: float) -> bool:
    bucket = context.buckets.get(key)
    if bucket is None:
        bucket = _Bucket(tokens=capacity, last_ns=float(context.now_ns), capacity=capacity, rate=sustained)
        context.buckets[key] = bucket
    elapsed = max(0.0, (context.now_ns - bucket.last_ns) / _CACHE_LINE)
    bucket.tokens = min(bucket.capacity, bucket.tokens + elapsed * bucket.rate)
    bucket.last_ns = float(context.now_ns)
    if bucket.tokens + 1e-9 >= amount:
        bucket.tokens -= amount
        return True
    return False


def _attribute_value(span: Span, key: str) -> Any:
    if key in span.attributes:
        return span.attributes[key]
    return span.resource_attributes.get(key)


def _kind_value(value: Any) -> str:
    if not isinstance(value, str):
        return str(value).upper()
    return value.upper().removeprefix("SPAN_KIND_")


def _status_value(value: Any) -> str:
    if not isinstance(value, str):
        return str(value).upper()
    return value.upper().removeprefix("STATUS_CODE_")


def _trace_state_entries(state: str) -> dict[str, str]:
    entries: dict[str, str] = {}
    for item in state.split(","):
        if "=" not in item:
            continue
        key, value = item.split("=", 1)
        entries[key.strip()] = value.strip()
    return entries


def evaluate_policy(policy: Policy, context: _Context, settings: Settings) -> Decision:
    """Evaluate a compiled policy against a trace and shared bucket state."""
    trace = context.trace
    policy_type = policy.type

    if policy_type == "always_sample":
        return Decision.SAMPLED
    if policy_type == "always_drop":
        return Decision.DROPPED
    if policy_type == "probabilistic":
        percentage, configured_salt = policy.compiled
        salt = configured_salt or settings.hash_salt
        ratio = fnv1a64(f"{salt}:{trace.trace_id}") / 0xFFFFFFFFFFFFFFFF
        return Decision.SAMPLED if ratio < percentage / 100 else Decision.NOT_SAMPLED
    if policy_type == "status_code":
        codes, invert = policy.compiled
        matched = any(_status_value(span.status_code) in codes for span in trace.spans)
        if invert:
            return _inverted(Decision.SAMPLED if matched else Decision.NOT_SAMPLED)
        return Decision.SAMPLED if matched else Decision.NOT_SAMPLED
    if policy_type == "string_attribute":
        key, values, is_regex, invert = policy.compiled
        found = False
        for span in trace.spans:
            for source in (span.attributes, span.resource_attributes):
                if key not in source:
                    continue
                value = source[key]
                if is_regex:
                    if any(pattern.fullmatch(str(value)) for pattern in policy.regexes):
                        found = True
                elif str(value) in values:
                    found = True
        decision = Decision.SAMPLED if found else Decision.NOT_SAMPLED
        return _inverted(decision) if invert else decision
    if policy_type == "numeric_attribute":
        key, minimum, maximum, invert = policy.compiled
        matched = False
        for span in trace.spans:
            value = _attribute_value(span, key)
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                continue
            if minimum is not None and value < minimum:
                continue
            if maximum is not None and value > maximum:
                continue
            matched = True
        decision = Decision.SAMPLED if matched else Decision.NOT_SAMPLED
        return _inverted(decision) if invert else decision
    if policy_type == "boolean_attribute":
        key, expected, invert = policy.compiled
        matched = any(
            isinstance(_attribute_value(span, key), bool) and _attribute_value(span, key) is expected
            for span in trace.spans
        )
        decision = Decision.SAMPLED if matched else Decision.NOT_SAMPLED
        return _inverted(decision) if invert else decision
    if policy_type == "latency":
        threshold, upper = policy.compiled
        duration = trace.duration_ms
        matched = duration >= threshold and (upper is None or duration <= upper)
        return Decision.SAMPLED if matched else Decision.NOT_SAMPLED
    if policy_type == "span_count":
        minimum, maximum = policy.compiled
        count = len(trace.spans)
        matched = (minimum is None or count >= minimum) and (maximum is None or count <= maximum)
        return Decision.SAMPLED if matched else Decision.NOT_SAMPLED
    if policy_type == "trace_state":
        key, values = policy.compiled
        matched = any(
            entry in values
            for span in trace.spans
            for entry in [_trace_state_entries(span.tracestate).get(key)]
            if entry is not None
        )
        return Decision.SAMPLED if matched else Decision.NOT_SAMPLED
    if policy_type == "trace_flags":
        return Decision.SAMPLED if any(span.flags & 1 for span in trace.spans) else Decision.NOT_SAMPLED
    if policy_type in {"rate_limiting", "bytes_limiting"}:
        if trace.arrival_ns <= 0:
            context.findings.append(
                Finding(
                    "TC0013",
                    Level.ERROR,
                    f"Stateful policy {policy.name!r} lacks a positive arrival timestamp for trace {trace.trace_id}.",
                    policy.path,
                    "Provide spans with arrival_unix_nano or end_time_unix_nano.",
                )
            )
            return Decision.NOT_SAMPLED
        sustained, capacity = policy.compiled
        per_shard_rate = sustained / settings.num_shards
        per_shard_capacity = capacity if capacity is not None else sustained * 2 / settings.num_shards
        amount = len(trace.spans) if policy_type == "rate_limiting" else trace.canonical_size_bytes
        allowed = _consume(
            context,
            (policy.path, context.shard),
            amount,
            per_shard_rate,
            per_shard_capacity,
        )
        return Decision.SAMPLED if allowed else Decision.NOT_SAMPLED
    if policy_type == "ottl_condition":
        conditions = policy.compiled
        matched = any(conditions.matches_span(span) and conditions.matches_event(span) for span in trace.spans)
        return Decision.SAMPLED if matched else Decision.NOT_SAMPLED
    if policy_type == "and":
        votes = [evaluate_policy(child, context, settings) for child in policy.children]
        positive = {
            Decision.SAMPLED,
            Decision.INVERT_SAMPLED,
        }
        return Decision.SAMPLED if all(vote in positive for vote in votes) else Decision.NOT_SAMPLED
    if policy_type == "not":
        vote = evaluate_policy(policy.children[0], context, settings)
        return Decision.NOT_SAMPLED if vote in {Decision.SAMPLED, Decision.INVERT_SAMPLED} else Decision.SAMPLED
    if policy_type == "drop":
        votes = [evaluate_policy(child, context, settings) for child in policy.children]
        return (
            Decision.DROPPED
            if any(vote in {Decision.SAMPLED, Decision.INVERT_SAMPLED} for vote in votes)
            else Decision.NOT_SAMPLED
        )
    if policy_type == "composite":
        order, allocations, total_rate = policy.compiled
        amount = len(trace.spans)
        for child_name in order:
            child = next(item for item in policy.children if item.name == child_name)
            percentage = allocations.get(child_name, 0.0)
            if percentage <= 0:
                continue
            vote = evaluate_policy(child, context, settings)
            if vote not in {Decision.SAMPLED, Decision.INVERT_SAMPLED}:
                continue
            rate = total_rate * percentage / 100 / settings.num_shards
            if _consume(
                context,
                (policy.path, child_name, context.shard),
                amount,
                rate,
                max(rate, 1.0),
            ):
                return Decision.SAMPLED
        return Decision.NOT_SAMPLED
    raise AssertionError(f"unhandled compiled policy type {policy_type}")


def _winner(votes: list[tuple[str, Decision]], final: Decision) -> str:
    for name, decision in votes:
        if decision == final:
            return name
        if final == Decision.SAMPLED and decision == Decision.INVERT_SAMPLED:
            return name
    return "default-no-matching-policy"


def evaluate(
    settings: Settings,
    policies: tuple[Policy, ...],
    traces: tuple[Trace, ...],
) -> tuple[Summary, tuple[Finding, ...]]:
    """Evaluate all traces in a deterministic, arrival-ordered simulation."""
    findings: list[Finding] = []
    results: list[EvaluationResult] = []
    votes_counter: dict[str, int] = {}
    buckets: dict[tuple[Any, ...], _Bucket] = {}

    ordered = sorted(traces, key=lambda trace: (trace.arrival_ns, trace.trace_id))
    for trace in ordered:
        for span in trace.spans:
            if span.end_ns < span.start_ns:
                findings.append(
                    Finding(
                        "TC0015",
                        Level.ERROR,
                        f"Span {span.span_id} in trace {trace.trace_id} has negative duration.",
                        span.path if hasattr(span, "path") else trace.trace_id,
                        "end_time_unix_nano must be greater than or equal to start_time_unix_nano.",
                    )
                )
        if (
            settings.maximum_trace_size_bytes is not None
            and trace.canonical_size_bytes > settings.maximum_trace_size_bytes
        ):
            findings.append(
                Finding(
                    "TC0012",
                    Level.ERROR,
                    f"Trace {trace.trace_id} exceeds maximum_trace_size_bytes.",
                    "configuration.maximum_trace_size_bytes",
                    f"canonical JSON size {trace.canonical_size_bytes} > {settings.maximum_trace_size_bytes}.",
                )
            )
        context = _Context(
            trace=trace,
            now_ns=trace.arrival_ns or trace.end_ns,
            shard=shard_for(trace.trace_id, settings.num_shards),
            buckets=buckets,
        )
        decisions: list[Decision] = []
        recorded: list[tuple[str, Decision]] = []
        for policy in policies:
            decision = evaluate_policy(policy, context, settings)
            decisions.append(decision)
            recorded.append((policy.name, decision))
            votes_counter[decision.value] = votes_counter.get(decision.value, 0) + 1
            if settings.sample_on_first_match and decision != Decision.NOT_SAMPLED:
                break
        final = aggregate(decisions)
        results.append(
            EvaluationResult(
                trace_id=trace.trace_id,
                decision=final,
                winning_policy=_winner(recorded, final),
                votes=tuple(recorded),
                shard=context.shard,
                duration_ms=trace.duration_ms,
                span_count=len(trace.spans),
                canonical_size_bytes=trace.canonical_size_bytes,
            )
        )
        late_spans = sum(1 for span in trace.spans if span.arrival_ns > trace.arrival_ns + settings.decision_wait_ns)
        if late_spans:
            level = (
                Level.WARNING
                if settings.sampled_cache_size == 0 and settings.non_sampled_cache_size == 0
                else Level.NOTE
            )
            findings.append(
                Finding(
                    "TC0008",
                    level,
                    f"Trace {trace.trace_id} has {late_spans} span(s) arriving after decision_wait.",
                    "configuration.decision_wait",
                    "Late spans can receive a different decision unless decision caches are "
                    "sized for the decision window.",
                )
            )
        findings.extend(context.findings)

    sampled = sum(1 for item in results if item.decision == Decision.SAMPLED)
    dropped = sum(1 for item in results if item.decision == Decision.DROPPED)
    not_sampled = len(results) - sampled - dropped
    late_total = sum(
        1 for trace in traces for span in trace.spans if span.arrival_ns > trace.arrival_ns + settings.decision_wait_ns
    )
    summary = Summary(
        traces=len(results),
        sampled=sampled,
        dropped=dropped,
        not_sampled=not_sampled,
        late_spans=late_total,
        effective_sample_rate=sampled / len(results) if results else 0.0,
        policy_votes=votes_counter,
        decisions=tuple(results),
    )
    return summary, tuple(findings)
