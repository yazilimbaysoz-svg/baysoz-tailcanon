"""Baysöz Labs <baysozlabs@proton.me> — policy compilation and static oracle."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .durations import duration_to_ns
from .errors import InputError
from .model import Finding, Level
from .ottl import compile_ottl
from .safety import compile_safe_regex

KNOWN_TYPES = frozenset(
    {
        "always_sample",
        "always_drop",
        "probabilistic",
        "status_code",
        "string_attribute",
        "numeric_attribute",
        "boolean_attribute",
        "latency",
        "span_count",
        "trace_state",
        "trace_flags",
        "rate_limiting",
        "bytes_limiting",
        "ottl_condition",
        "and",
        "not",
        "drop",
        "composite",
    }
)
_LIMITING_TYPES = frozenset({"rate_limiting", "bytes_limiting", "composite"})
_NESTED_TYPES = frozenset({"and", "not", "drop", "composite"})


@dataclass(frozen=True)
class Settings:
    """Validated tail sampling processor settings."""

    decision_wait_ns: int
    num_traces: int
    num_shards: int
    expected_new_traces_per_sec: float
    sample_on_first_match: bool
    drop_pending_traces_on_shutdown: bool
    maximum_trace_size_bytes: int | None
    sampled_cache_size: int
    non_sampled_cache_size: int
    hash_salt: str
    replicas: int


@dataclass(frozen=True)
class Policy:
    """A validated policy node with compiled helpers."""

    name: str
    type: str
    config: dict[str, Any]
    path: str
    children: tuple[Policy, ...] = ()
    compiled: Any = None
    regexes: tuple[Any, ...] = ()

    def descendants(self) -> list[Policy]:
        """Return all nested policies including this node."""
        result = [self]
        for child in self.children:
            result.extend(child.descendants())
        return result


def _mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError(f"{path}: expected mapping, got {type(value).__name__}")
    return value


def _number(value: Any, path: str, minimum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InputError(f"{path}: expected number")
    number = float(value)
    if number != number or number in {float("inf"), float("-inf")}:
        raise InputError(f"{path}: non-finite number")
    if minimum is not None and number < minimum:
        raise InputError(f"{path}: value must be >= {minimum}")
    return number


def _integer(value: Any, path: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InputError(f"{path}: expected integer")
    if value < minimum:
        raise InputError(f"{path}: value must be >= {minimum}")
    return value


def _string(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value:
        raise InputError(f"{path}: expected non-empty string")
    return value


def _bool(value: Any, path: str) -> bool:
    if not isinstance(value, bool):
        raise InputError(f"{path}: expected boolean")
    return value


def _list(value: Any, path: str) -> list[Any]:
    if not isinstance(value, list):
        raise InputError(f"{path}: expected list")
    return value


def compile_settings(config: dict[str, Any], replicas: int) -> Settings:
    """Validate processor-level settings before any policy is compiled."""
    decision_wait_ns = duration_to_ns(config.get("decision_wait", "30s"), "configuration.decision_wait")
    num_traces = _integer(config.get("num_traces", 50_000), "configuration.num_traces", 1)
    num_shards = _integer(config.get("num_shards", 1), "configuration.num_shards", 1)
    if num_shards > 256:
        raise InputError("configuration.num_shards: maximum is 256")
    expected = _number(
        config.get("expected_new_traces_per_sec", 0),
        "configuration.expected_new_traces_per_sec",
        0,
    )
    cache = _mapping(config.get("decision_cache", {}), "configuration.decision_cache")
    maximum = config.get("maximum_trace_size_bytes")
    maximum_bytes = None if maximum is None else _integer(maximum, "configuration.maximum_trace_size_bytes", 1)
    return Settings(
        decision_wait_ns=decision_wait_ns,
        num_traces=num_traces,
        num_shards=num_shards,
        expected_new_traces_per_sec=expected,
        sample_on_first_match=_bool(config.get("sample_on_first_match", False), "configuration.sample_on_first_match"),
        drop_pending_traces_on_shutdown=_bool(
            config.get("drop_pending_traces_on_shutdown", False),
            "configuration.drop_pending_traces_on_shutdown",
        ),
        maximum_trace_size_bytes=maximum_bytes,
        sampled_cache_size=_integer(
            cache.get("sampled_cache_size", 0), "configuration.decision_cache.sampled_cache_size"
        ),
        non_sampled_cache_size=_integer(
            cache.get("non_sampled_cache_size", 0),
            "configuration.decision_cache.non_sampled_cache_size",
        ),
        hash_salt=_string(config.get("hash_salt", "baysoz-tailcanon"), "configuration.hash_salt"),
        replicas=replicas,
    )


def compile_policy(raw: Any, path: str, names: dict[str, str]) -> Policy:
    """Compile one policy node, rejecting unknown or malformed constructs."""
    source = _mapping(raw, path)
    name = _string(source.get("name"), f"{path}.name")
    if len(name) > 128:
        raise InputError(f"{path}.name: exceeds 128 characters")
    if name in names:
        raise InputError(f"{path}.name: duplicate policy name {name!r} first seen at {names[name]}")
    names[name] = path
    policy_type = _string(source.get("type"), f"{path}.type")
    if policy_type not in KNOWN_TYPES:
        raise InputError(
            f"{path}.type: unsupported policy {policy_type!r}; supported: " + ", ".join(sorted(KNOWN_TYPES))
        )

    children: tuple[Policy, ...] = ()
    compiled: Any = None
    regexes: tuple[Any, ...] = ()
    key_path = f"{path}.{policy_type}"

    if policy_type in {"always_sample", "always_drop", "trace_flags"}:
        compiled = policy_type
    elif policy_type == "probabilistic":
        block = _mapping(source.get("probabilistic"), key_path)
        percentage = _number(block.get("sampling_percentage"), f"{key_path}.sampling_percentage", 0)
        if percentage > 100:
            raise InputError(f"{key_path}.sampling_percentage: maximum is 100")
        compiled = (
            percentage,
            _string(block.get("hash_salt", ""), f"{key_path}.hash_salt") if "hash_salt" in block else "",
        )
    elif policy_type == "status_code":
        block = _mapping(source.get("status_code"), key_path)
        codes = _list(block.get("status_codes"), f"{key_path}.status_codes")
        normalized = [
            _string(code, f"{key_path}.status_codes[{index}]").upper().removeprefix("STATUS_CODE_")
            for index, code in enumerate(codes)
        ]
        if not normalized or any(code not in {"OK", "ERROR", "UNSET"} for code in normalized):
            raise InputError(f"{key_path}.status_codes: expected OK, ERROR or UNSET")
        compiled = (frozenset(normalized), _bool(block.get("invert_match", False), f"{key_path}.invert_match"))
    elif policy_type == "string_attribute":
        block = _mapping(source.get("string_attribute"), key_path)
        key = _string(block.get("key"), f"{key_path}.key")
        values = _list(block.get("values"), f"{key_path}.values")
        if not values:
            raise InputError(f"{key_path}.values: must not be empty")
        enabled_regex = _bool(block.get("enabled_regex_matching", False), f"{key_path}.enabled_regex_matching")
        inverted = _bool(block.get("invert_match", False), f"{key_path}.invert_match")
        if enabled_regex:
            regexes = tuple(
                compile_safe_regex(value, f"{key_path}.values[{index}]") for index, value in enumerate(values)
            )
            compiled = (key, None, True, inverted)
        else:
            compiled = (
                key,
                frozenset(_string(value, f"{key_path}.values[{index}]") for index, value in enumerate(values)),
                False,
                inverted,
            )
    elif policy_type == "numeric_attribute":
        block = _mapping(source.get("numeric_attribute"), key_path)
        key = _string(block.get("key"), f"{key_path}.key")
        minimum = block.get("min_value")
        maximum = block.get("max_value")
        if minimum is None and maximum is None:
            raise InputError(f"{key_path}: min_value or max_value is required")
        compiled = (
            key,
            None if minimum is None else _number(minimum, f"{key_path}.min_value"),
            None if maximum is None else _number(maximum, f"{key_path}.max_value"),
            _bool(block.get("invert_match", False), f"{key_path}.invert_match"),
        )
    elif policy_type == "boolean_attribute":
        block = _mapping(source.get("boolean_attribute"), key_path)
        key = _string(block.get("key"), f"{key_path}.key")
        expected = _bool(block.get("value"), f"{key_path}.value")
        compiled = (key, expected, _bool(block.get("invert_match", False), f"{key_path}.invert_match"))
    elif policy_type == "latency":
        block = _mapping(source.get("latency"), key_path)
        threshold = _number(block.get("threshold_ms"), f"{key_path}.threshold_ms", 0)
        upper = block.get("upper_threshold_ms")
        compiled = (threshold, None if upper is None else _number(upper, f"{key_path}.upper_threshold_ms", threshold))
    elif policy_type == "span_count":
        block = _mapping(source.get("span_count"), key_path)
        minimum = block.get("min_spans")
        maximum = block.get("max_spans")
        if minimum is None and maximum is None:
            raise InputError(f"{key_path}: min_spans or max_spans is required")
        low = None if minimum is None else _integer(minimum, f"{key_path}.min_spans")
        high = None if maximum is None else _integer(maximum, f"{key_path}.max_spans")
        if low is not None and high is not None and low > high:
            raise InputError(f"{key_path}: min_spans exceeds max_spans")
        compiled = (low, high)
    elif policy_type == "trace_state":
        block = _mapping(source.get("trace_state"), key_path)
        key = _string(block.get("key"), f"{key_path}.key")
        values = frozenset(
            _string(value, f"{key_path}.values[{index}]")
            for index, value in enumerate(_list(block.get("values"), f"{key_path}.values"))
        )
        if not values:
            raise InputError(f"{key_path}.values: must not be empty")
        compiled = (key, values)
    elif policy_type in _LIMITING_TYPES and policy_type != "composite":
        block = _mapping(source.get(policy_type), key_path)
        rate_key = "spans_per_second" if policy_type == "rate_limiting" else "bytes_per_second"
        sustained = _number(block.get(rate_key), f"{key_path}.{rate_key}", 0.000001)
        burst = block.get("burst_capacity")
        capacity = None if burst is None else _number(burst, f"{key_path}.burst_capacity", 0.000001)
        compiled = (sustained, capacity)
    elif policy_type == "ottl_condition":
        compiled = compile_ottl(source.get("ottl_condition"), key_path)
    elif policy_type in {"and", "drop"}:
        nested_key = f"{policy_type}_sub_policy"
        nested = _list(source.get(policy_type, {}).get(nested_key), f"{key_path}.{nested_key}")
        if not nested:
            raise InputError(f"{key_path}.{nested_key}: must not be empty")
        children = tuple(
            compile_policy(item, f"{path}.{policy_type}.{nested_key}[{index}]", names)
            for index, item in enumerate(nested)
        )
    elif policy_type == "not":
        child_raw = _mapping(source.get("not", {}), key_path).get("not_sub_policy")
        children = (compile_policy(child_raw, f"{path}.not.not_sub_policy", names),)
    elif policy_type == "composite":
        block = _mapping(source.get("composite"), key_path)
        nested = _list(block.get("composite_sub_policy"), f"{key_path}.composite_sub_policy")
        if not nested:
            raise InputError(f"{key_path}.composite_sub_policy: must not be empty")
        children = tuple(
            compile_policy(item, f"{path}.composite.composite_sub_policy[{index}]", names)
            for index, item in enumerate(nested)
        )
        child_names = {child.name for child in children}
        order = [
            _string(item, f"{key_path}.policy_order[{index}]")
            for index, item in enumerate(_list(block.get("policy_order"), f"{key_path}.policy_order"))
        ]
        if not order or any(item not in child_names for item in order) or len(set(order)) != len(order):
            raise InputError(f"{key_path}.policy_order: must list unique sub-policy names")
        allocations: dict[str, float] = {}
        for index, item in enumerate(_list(block.get("rate_allocation", []), f"{key_path}.rate_allocation")):
            allocation = _mapping(item, f"{key_path}.rate_allocation[{index}]")
            policy_name = _string(allocation.get("policy"), f"{key_path}.rate_allocation[{index}].policy")
            percent = _number(allocation.get("percent"), f"{key_path}.rate_allocation[{index}].percent", 0)
            if policy_name not in child_names:
                raise InputError(f"{key_path}.rate_allocation[{index}].policy: unknown sub-policy")
            if percent > 100:
                raise InputError(f"{key_path}.rate_allocation[{index}].percent: maximum is 100")
            allocations[policy_name] = percent
        if sum(allocations.values()) > 100:
            raise InputError(f"{key_path}.rate_allocation: total percent exceeds 100")
        total_rate = _number(
            block.get("max_total_spans_per_second"), f"{key_path}.max_total_spans_per_second", 0.000001
        )
        compiled = (tuple(order), allocations, total_rate)

    return Policy(
        name=name,
        type=policy_type,
        config=source,
        path=path,
        children=children,
        compiled=compiled,
        regexes=regexes,
    )


def compile_policies(config: dict[str, Any], replicas: int) -> tuple[Settings, tuple[Policy, ...]]:
    """Compile processor settings and all top-level policies."""
    settings = compile_settings(config, replicas)
    raw_policies = _list(config.get("policies"), "configuration.policies")
    if not raw_policies:
        raise InputError("configuration.policies: must not be empty")
    names: dict[str, str] = {}
    policies = tuple(
        compile_policy(raw, f"configuration.policies[{index}]", names) for index, raw in enumerate(raw_policies)
    )
    return settings, policies


def _has_catch_all(policies: tuple[Policy, ...]) -> bool:
    for policy in policies:
        if policy.type == "always_sample":
            return True
        if policy.type == "probabilistic" and policy.compiled[0] == 100:
            return True
        if policy.type == "not" and any(child.type == "always_drop" for child in policy.children):
            return True
        if policy.type == "composite":
            order = policy.compiled[0]
            by_name = {child.name: child for child in policy.children}
            if order and by_name[order[-1]].type == "always_sample":
                return True
    return False


def _drops_exit_spans(policy: Policy) -> bool:
    if policy.type not in {"drop", "not"}:
        return False
    for node in policy.descendants():
        if node.type == "string_attribute":
            key, values, is_regex, _invert = node.compiled
            if key.strip().lower().removeprefix("span.") != "kind":
                continue
            candidates = list(values or ())
            candidates.extend(pattern.pattern for pattern in node.regexes)
            if any("client" in value.lower() or "producer" in value.lower() for value in candidates):
                return True
            if is_regex and not candidates:
                return True
        if node.type == "ottl_condition" and node.compiled is not None:
            kinds = {kind.upper() for kind in node.compiled.kind_names()}
            if "CLIENT" in kinds or "PRODUCER" in kinds:
                return True
    return False


def _has_limiting(policies: tuple[Policy, ...]) -> bool:
    return any(node.type in _LIMITING_TYPES for policy in policies for node in policy.descendants())


def analyze_static(settings: Settings, policies: tuple[Policy, ...]) -> tuple[Finding, ...]:
    """Generate static conformance warnings without telemetry."""
    findings: list[Finding] = []
    if not _has_catch_all(policies):
        findings.append(
            Finding(
                "TC0001",
                Level.WARNING,
                "No catch-all policy: traces matching no policy are not sampled.",
                "configuration.policies",
                "Add a final always_sample policy or a 100% probabilistic policy.",
            )
        )
    for policy in policies:
        if _drops_exit_spans(policy):
            findings.append(
                Finding(
                    "TC0002",
                    Level.WARNING,
                    f"Policy {policy.name!r} can drop client or producer spans, breaking service-map edges.",
                    policy.path,
                    "Restrict drop/not policies to internal/server spans or add an exception.",
                )
            )
    if _has_limiting(policies) and (settings.replicas > 1 or settings.num_shards > 1):
        effective = settings.replicas * settings.num_shards
        findings.append(
            Finding(
                "TC0003",
                Level.WARNING,
                f"Rate/byte limits are enforced independently on {effective} replica-shard buckets.",
                "configuration",
                f"Aggregate sustained limit can reach "
                f"{settings.replicas * settings.num_shards}x configured value; "
                "burst capacity scales with shards.",
            )
        )
    for policy in policies:
        for node in policy.descendants():
            if node.type in {"string_attribute", "numeric_attribute", "boolean_attribute"}:
                block = _mapping(node.config.get(node.type), node.path)
                if block.get("invert_match") is True:
                    findings.append(
                        Finding(
                            "TC0004",
                            Level.WARNING,
                            f"Policy {node.name!r} uses deprecated invert_match decisions.",
                            node.path,
                            "Prefer drop or not policies for deterministic decision semantics.",
                        )
                    )
    if settings.sample_on_first_match:
        seen_sample = False
        for policy in policies:
            if seen_sample and policy.type in {"drop", "always_drop"}:
                findings.append(
                    Finding(
                        "TC0005",
                        Level.WARNING,
                        f"Drop policy {policy.name!r} is unreachable under sample_on_first_match.",
                        policy.path,
                        "Move the drop policy before sampling policies or disable first-match mode.",
                    )
                )
                break
            if policy.type in {"always_sample", "probabilistic", "status_code"}:
                seen_sample = True
    for policy in policies:
        if policy.type == "composite":
            order = policy.compiled[0]
            by_name = {child.name: child for child in policy.children}
            if order and by_name[order[-1]].type != "always_sample":
                findings.append(
                    Finding(
                        "TC0006",
                        Level.WARNING,
                        f"Composite policy {policy.name!r} has no trailing always_sample capacity.",
                        policy.path,
                        "Reserve remaining rate allocation with a catch-all sub-policy.",
                    )
                )
    if settings.expected_new_traces_per_sec > 0:
        expected_in_flight = settings.expected_new_traces_per_sec * (settings.decision_wait_ns / 1_000_000_000)
        if expected_in_flight > settings.num_traces:
            findings.append(
                Finding(
                    "TC0007",
                    Level.WARNING,
                    "Expected in-flight traces exceed num_traces; early eviction will drop traces.",
                    "configuration.num_traces",
                    f"expected_new_traces_per_sec * decision_wait = {expected_in_flight:.1f} > {settings.num_traces}.",
                )
            )
    return tuple(findings)
