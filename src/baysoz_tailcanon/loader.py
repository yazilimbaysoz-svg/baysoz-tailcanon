"""Baysöz Labs <baysozlabs@proton.me> — input loading for baysoz-tailcanon."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from .errors import InputError
from .model import Span, Trace

MAX_INPUT_BYTES = 32 * 1024 * 1024
MAX_SPANS = 100_000
MAX_TRACES = 20_000

_KIND_NAMES = {
    0: "SPAN_KIND_UNSPECIFIED",
    1: "SPAN_KIND_INTERNAL",
    2: "SPAN_KIND_SERVER",
    3: "SPAN_KIND_CLIENT",
    4: "SPAN_KIND_PRODUCER",
    5: "SPAN_KIND_CONSUMER",
}
_STATUS_NAMES = {0: "UNSET", 1: "OK", 2: "ERROR"}


def load_document(path: str | Path) -> Any:
    """Load a YAML or JSON document with strict size limits."""
    file_path = Path(path)
    if not file_path.is_file():
        raise InputError(f"{file_path}: file not found")
    size = file_path.stat().st_size
    if size == 0:
        raise InputError(f"{file_path}: empty input")
    if size > MAX_INPUT_BYTES:
        raise InputError(f"{file_path}: input exceeds {MAX_INPUT_BYTES} byte safety limit")
    raw = file_path.read_text(encoding="utf-8")
    try:
        if file_path.suffix.lower() in {".json", ".jsonl"}:
            return json.loads(raw)
        return yaml.safe_load(raw)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise InputError(f"{file_path}: malformed document: {exc}") from exc


def extract_tail_sampling_config(document: Any) -> dict[str, Any]:
    """Extract the tail_sampling block from a Collector config or raw block."""
    if not isinstance(document, dict):
        raise InputError("configuration: top level must be a mapping")
    processors = document.get("processors")
    if isinstance(processors, dict) and "tail_sampling" in processors:
        config = processors["tail_sampling"]
    elif "policies" in document:
        config = document
    else:
        raise InputError("configuration: missing processors.tail_sampling or policies")
    if not isinstance(config, dict):
        raise InputError("configuration: tail_sampling block must be a mapping")
    return config


def _as_mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise InputError(f"{path}: expected mapping, got {type(value).__name__}")
    return value


def _as_int(value: Any, path: str) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise InputError(f"{path}: expected integer nanoseconds")
    try:
        return int(value)
    except ValueError as exc:
        raise InputError(f"{path}: invalid integer {value!r}") from exc


def _decode_value(value: Any, path: str) -> Any:
    if value is None:
        return None
    if not isinstance(value, dict):
        return value
    for key in ("stringValue", "boolValue", "intValue", "doubleValue"):
        if key in value:
            return value[key]
    if "arrayValue" in value:
        array = _as_mapping(value["arrayValue"], path)
        values = array.get("values", [])
        if not isinstance(values, list):
            raise InputError(f"{path}: arrayValue.values must be a list")
        return [_decode_value(item, f"{path}[{index}]") for index, item in enumerate(values)]
    if "kvlistValue" in value:
        kvlist = _as_mapping(value["kvlistValue"], path)
        return _decode_attributes(kvlist.get("values", []), path)
    raise InputError(f"{path}: unsupported OTLP value entry")


def _decode_attributes(values: Any, path: str) -> dict[str, Any]:
    if values is None:
        return {}
    if isinstance(values, dict):
        return dict(values)
    if not isinstance(values, list):
        raise InputError(f"{path}: attributes must be a mapping or list")
    result: dict[str, Any] = {}
    for index, item in enumerate(values):
        entry = _as_mapping(item, f"{path}[{index}]")
        key = entry.get("key")
        if not isinstance(key, str) or not key:
            raise InputError(f"{path}[{index}]: missing attribute key")
        result[key] = _decode_value(entry.get("value"), f"{path}[{index}].value")
    return result


def _decode_kind(value: Any, path: str) -> str:
    if isinstance(value, str):
        if value.isdigit():
            return _KIND_NAMES.get(int(value), value)
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return _KIND_NAMES.get(value, f"SPAN_KIND_UNKNOWN_{value}")
    raise InputError(f"{path}: invalid span kind")


def _decode_status(value: Any, path: str) -> str:
    if value is None:
        return "UNSET"
    if isinstance(value, str):
        upper = value.upper().removeprefix("STATUS_CODE_")
        if upper in _STATUS_NAMES.values():
            return upper
        raise InputError(f"{path}: invalid status code {value!r}")
    status = _as_mapping(value, path)
    code = status.get("code", 0)
    if isinstance(code, str):
        return _decode_status(code, path)
    if isinstance(code, int) and not isinstance(code, bool):
        return _STATUS_NAMES.get(code, f"UNKNOWN_{code}")
    raise InputError(f"{path}: invalid status code")


def _decode_events(values: Any, path: str) -> tuple[dict[str, Any], ...]:
    if not values:
        return ()
    if not isinstance(values, list):
        raise InputError(f"{path}: events must be a list")
    events: list[dict[str, Any]] = []
    for index, item in enumerate(values):
        event = _as_mapping(item, f"{path}[{index}]")
        name = event.get("name")
        if not isinstance(name, str):
            raise InputError(f"{path}[{index}]: missing event name")
        events.append(
            {
                "name": name,
                "attributes": _decode_attributes(event.get("attributes", {}), f"{path}[{index}].attributes"),
                "time_unix_nano": event.get("timeUnixNano", event.get("time_unix_nano")),
            }
        )
    return tuple(events)


def _normalize_span(raw: Any, path: str, resource: dict[str, Any], default_trace_id: str | None = None) -> Span:
    span = _as_mapping(raw, path)
    trace_id = span.get("trace_id", span.get("traceId", default_trace_id))
    if not isinstance(trace_id, str) or not trace_id:
        raise InputError(f"{path}: missing trace_id")
    if not re_is_hex(trace_id):
        raise InputError(f"{path}: trace_id must be hexadecimal")
    span_id = span.get("span_id", span.get("spanId"))
    if not isinstance(span_id, str) or not span_id:
        raise InputError(f"{path}: missing span_id")
    start_value = span.get("start_time_unix_nano", span.get("startTimeUnixNano", 0))
    end_value = span.get("end_time_unix_nano", span.get("endTimeUnixNano", 0))
    start_ns = _as_int(start_value, f"{path}.start_time_unix_nano")
    end_ns = _as_int(end_value, f"{path}.end_time_unix_nano")
    arrival_value = span.get("arrival_unix_nano", end_ns)
    arrival_ns = _as_int(arrival_value, f"{path}.arrival_unix_nano")
    attributes = _decode_attributes(span.get("attributes", {}), f"{path}.attributes")
    span_resource = _decode_attributes(span.get("resource_attributes", {}), f"{path}.resource_attributes")
    merged_resource = {**resource, **span_resource}
    flags_value = span.get("flags", 0)
    if isinstance(flags_value, bool) or not isinstance(flags_value, (int, str)):
        raise InputError(f"{path}.flags: expected integer")
    return Span(
        span_id=str(span_id),
        name=str(span.get("name", "")),
        kind=_decode_kind(span.get("kind", "SPAN_KIND_INTERNAL"), f"{path}.kind"),
        attributes=attributes,
        resource_attributes=merged_resource,
        status_code=_decode_status(span.get("status"), f"{path}.status"),
        start_ns=start_ns,
        end_ns=end_ns,
        arrival_ns=arrival_ns,
        tracestate=str(span.get("tracestate", span.get("traceState", ""))),
        flags=int(flags_value),
        events=_decode_events(span.get("events", []), f"{path}.events"),
    )


def re_is_hex(value: str) -> bool:
    """Accept 16 or 32 hexadecimal trace identifiers used by W3C and OTLP."""
    if len(value) not in {16, 32}:
        return False
    return all(character in "0123456789abcdefABCDEF" for character in value)


def _from_resource_spans(document: dict[str, Any]) -> list[Trace]:
    groups = document.get("resourceSpans")
    if not isinstance(groups, list):
        raise InputError("traces: resourceSpans must be a list")
    collected: dict[str, list[Span]] = {}
    for group_index, group in enumerate(groups):
        group_map = _as_mapping(group, f"traces.resourceSpans[{group_index}]")
        resource = _decode_attributes(
            group_map.get("resource", {}).get("attributes", []),
            f"traces.resourceSpans[{group_index}].resource.attributes",
        )
        scopes = group_map.get("scopeSpans", group_map.get("instrumentationLibrarySpans", []))
        if not isinstance(scopes, list):
            raise InputError(f"traces.resourceSpans[{group_index}].scopeSpans must be a list")
        for scope_index, scope in enumerate(scopes):
            scope_map = _as_mapping(scope, f"traces.resourceSpans[{group_index}].scopeSpans[{scope_index}]")
            spans = scope_map.get("spans", [])
            if not isinstance(spans, list):
                raise InputError(f"traces.resourceSpans[{group_index}].scopeSpans[{scope_index}].spans must be a list")
            for span_index, raw_span in enumerate(spans):
                path = f"traces.resourceSpans[{group_index}].scopeSpans[{scope_index}].spans[{span_index}]"
                span = _normalize_span(raw_span, path, resource)
                collected.setdefault(span.span_id and _trace_of(raw_span, span), []).append(span)
    return _build_traces(collected)


def _trace_of(raw_span: Any, span: Span) -> str:
    if isinstance(raw_span, dict):
        value = raw_span.get("trace_id", raw_span.get("traceId"))
        if isinstance(value, str) and value:
            return value
    return span.span_id


def _build_traces(collected: dict[str, list[Span]]) -> list[Trace]:
    total = sum(len(spans) for spans in collected.values())
    if total > MAX_SPANS:
        raise InputError(f"traces: exceeds {MAX_SPANS} span safety limit")
    if len(collected) > MAX_TRACES:
        raise InputError(f"traces: exceeds {MAX_TRACES} trace safety limit")
    if total == 0:
        raise InputError("traces: no spans found")
    return [Trace(trace_id=trace_id, spans=tuple(spans)) for trace_id, spans in sorted(collected.items())]


def load_traces(path: str | Path) -> list[Trace]:
    """Load normalized traces or an OTLP/JSON export into deterministic traces."""
    document = load_document(path)
    if not isinstance(document, dict):
        raise InputError("traces: top level must be a mapping")
    if "resourceSpans" in document:
        return _from_resource_spans(document)
    entries = document.get("traces")
    if not isinstance(entries, list):
        raise InputError("traces: expected 'traces' or 'resourceSpans'")
    collected: dict[str, list[Span]] = {}
    for trace_index, entry in enumerate(entries):
        trace_map = _as_mapping(entry, f"traces[{trace_index}]")
        trace_id = trace_map.get("trace_id", trace_map.get("traceId"))
        if not isinstance(trace_id, str) or not re_is_hex(trace_id):
            raise InputError(f"traces[{trace_index}]: invalid trace_id")
        resource = _decode_attributes(trace_map.get("resource", {}), f"traces[{trace_index}].resource")
        spans = trace_map.get("spans", [])
        if not isinstance(spans, list):
            raise InputError(f"traces[{trace_index}].spans must be a list")
        for span_index, raw_span in enumerate(spans):
            span = _normalize_span(
                raw_span,
                f"traces[{trace_index}].spans[{span_index}]",
                resource,
                trace_id,
            )
            collected.setdefault(trace_id, []).append(span)
    return _build_traces(collected)
