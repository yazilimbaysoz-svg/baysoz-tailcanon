"""Baysöz Labs <baysozlabs@proton.me> — zero-defect test suite."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

import pytest

from baysoz_tailcanon.cli import main
from baysoz_tailcanon.errors import InputError
from baysoz_tailcanon.evaluator import evaluate
from baysoz_tailcanon.loader import (
    _normalize_span,
    extract_tail_sampling_config,
    load_document,
    load_traces,
)
from baysoz_tailcanon.model import Decision, Level, Trace
from baysoz_tailcanon.policy import analyze_static, compile_policies
from baysoz_tailcanon.report import build_sarif

ATTRIBUTION = "Baysöz Labs <baysozlabs@proton.me>"


def _compile(config: dict[str, Any], replicas: int = 1) -> tuple[Any, tuple[Any, ...]]:
    settings, policies = compile_policies(extract_tail_sampling_config(config), replicas)
    return settings, policies


def _run(config: dict[str, Any], traces: list[dict[str, Any]], replicas: int = 1) -> tuple[Any, tuple[Any, ...]]:
    settings, policies = _compile(config, replicas)
    loaded = tuple(
        Trace(
            trace_id=item["trace_id"],
            spans=tuple(
                _normalize_span(
                    span,
                    f"traces[{index}].spans[{span_index}]",
                    item.get("resource", {}),
                    item["trace_id"],
                )
                for span_index, span in enumerate(item["spans"])
            ),
        )
        for index, item in enumerate(traces)
    )
    return evaluate(settings, policies, loaded)


def test_version_and_help_carry_attribution(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as version:
        main(["--version"])
    assert version.value.code == 0
    assert ATTRIBUTION in capsys.readouterr().out

    with pytest.raises(SystemExit) as help_exit:
        main(["--help"])
    assert help_exit.value.code == 0
    assert ATTRIBUTION in capsys.readouterr().out


def test_empty_policy_set_is_rejected(collector_config: Callable[..., dict[str, Any]]) -> None:
    with pytest.raises(InputError, match="must not be empty"):
        _compile(collector_config([]))


def test_no_catch_all_warning_and_sarif(collector_config: Callable[..., dict[str, Any]]) -> None:
    config = collector_config([{"name": "errors", "type": "status_code", "status_code": {"status_codes": ["ERROR"]}}])
    settings, policies = _compile(config)
    findings = analyze_static(settings, policies)
    assert any(item.rule_id == "TC0001" for item in findings)
    sarif = build_sarif(findings, "1.0.0")
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["fullName"].endswith(ATTRIBUTION)


def test_drop_policy_detects_client_span_loss(collector_config: Callable[..., dict[str, Any]]) -> None:
    config = collector_config(
        [
            {
                "name": "drop-exit-spans",
                "type": "drop",
                "drop": {
                    "drop_sub_policy": [
                        {
                            "name": "client-kind",
                            "type": "string_attribute",
                            "string_attribute": {
                                "key": "span.kind",
                                "values": ["CLIENT"],
                            },
                        }
                    ]
                },
            },
            {"name": "sample-all", "type": "always_sample"},
        ]
    )
    settings, policies = _compile(config)
    findings = analyze_static(settings, policies)
    assert any(item.rule_id == "TC0002" and item.level == Level.WARNING for item in findings)


def test_rate_limit_inflation_warning(collector_config: Callable[..., dict[str, Any]]) -> None:
    config = collector_config(
        [
            {
                "name": "rate",
                "type": "rate_limiting",
                "rate_limiting": {"spans_per_second": 10, "burst_capacity": 20},
            },
            {"name": "sample-all", "type": "always_sample"},
        ],
        num_shards=2,
    )
    settings, policies = _compile(config, replicas=3)
    findings = analyze_static(settings, policies)
    warning = next(item for item in findings if item.rule_id == "TC0003")
    assert "6 replica-shard" in warning.message


def test_probabilistic_policy_is_deterministic(
    collector_config: Callable[..., dict[str, Any]],
    make_trace: Callable[..., dict[str, Any]],
) -> None:
    zero = collector_config([{"name": "p0", "type": "probabilistic", "probabilistic": {"sampling_percentage": 0}}])
    hundred = collector_config(
        [{"name": "p100", "type": "probabilistic", "probabilistic": {"sampling_percentage": 100}}]
    )
    trace = make_trace("0123456789abcdef")
    summary_zero, _ = _run(zero, [trace])
    summary_hundred, _ = _run(hundred, [trace])
    assert summary_zero.decisions[0].decision == Decision.NOT_SAMPLED
    assert summary_hundred.decisions[0].decision == Decision.SAMPLED


def test_drop_decision_beats_sample(
    collector_config: Callable[..., dict[str, Any]],
    make_trace: Callable[..., dict[str, Any]],
) -> None:
    config = collector_config(
        [
            {"name": "sample", "type": "always_sample"},
            {
                "name": "drop",
                "type": "drop",
                "drop": {"drop_sub_policy": [{"name": "drop-all", "type": "always_sample"}]},
            },
        ]
    )
    summary, _ = _run(config, [make_trace("abcdef0123456789")])
    assert summary.decisions[0].decision == Decision.DROPPED


def test_rate_limiting_token_bucket_refills(
    collector_config: Callable[..., dict[str, Any]],
    make_trace: Callable[..., dict[str, Any]],
) -> None:
    config = collector_config(
        [
            {
                "name": "rate",
                "type": "rate_limiting",
                "rate_limiting": {"spans_per_second": 1, "burst_capacity": 1},
            }
        ],
        decision_wait="30s",
    )
    traces = [
        make_trace("1111111111111111", arrival_ns=1_000_000_000),
        make_trace("2222222222222222", arrival_ns=1_100_000_000),
        make_trace("3333333333333333", arrival_ns=3_000_000_000),
    ]
    summary, findings = _run(config, traces)
    decisions = [item.decision for item in summary.decisions]
    assert decisions == [Decision.SAMPLED, Decision.NOT_SAMPLED, Decision.SAMPLED]
    assert not any(item.level == Level.ERROR for item in findings)


def test_rate_limiting_denies_over_budget(
    collector_config: Callable[..., dict[str, Any]],
    make_trace: Callable[..., dict[str, Any]],
) -> None:
    config = collector_config(
        [
            {
                "name": "rate",
                "type": "rate_limiting",
                "rate_limiting": {"spans_per_second": 1, "burst_capacity": 1},
            }
        ],
        decision_wait="30s",
    )
    traces = [
        make_trace("4444444444444444", arrival_ns=1_000_000_000),
        make_trace("5555555555555555", arrival_ns=1_010_000_000),
    ]
    summary, _ = _run(config, traces)
    assert summary.decisions[0].decision == Decision.SAMPLED
    assert summary.decisions[1].decision == Decision.NOT_SAMPLED


def test_ottl_subset_evaluates_span_and_event_conditions(
    collector_config: Callable[..., dict[str, Any]],
    make_trace: Callable[..., dict[str, Any]],
) -> None:
    config = collector_config(
        [
            {
                "name": "checkout-exceptions",
                "type": "ottl_condition",
                "ottl_condition": {
                    "error_mode": "ignore",
                    "span": [
                        'resource.attributes["service.name"] == "checkout"',
                        'span.attributes["http.status_code"] >= 500',
                    ],
                    "spanevent": ['spanevent.name == "exception"'],
                },
            },
            {"name": "sample-all", "type": "always_sample"},
        ]
    )
    span = make_trace("6666666666666666")["spans"][0]
    span["attributes"]["http.status_code"] = 503
    span["events"] = [{"name": "exception", "attributes": {"reason": "timeout"}}]
    summary, findings = _run(config, [make_trace("6666666666666666", spans=[span])])
    assert summary.decisions[0].decision == Decision.SAMPLED
    assert not any(item.level == Level.ERROR for item in findings)


def test_otlp_json_export_is_normalized(tmp_path: Path) -> None:
    export = {
        "resourceSpans": [
            {
                "resource": {"attributes": [{"key": "service.name", "value": {"stringValue": "payments"}}]},
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "77777777777777777777777777777777",
                                "spanId": "aaaaaaaaaaaaaaaa",
                                "name": "charge",
                                "kind": 3,
                                "startTimeUnixNano": "1000000000",
                                "endTimeUnixNano": "1200000000",
                                "status": {"code": 2},
                                "traceState": "vendor=one",
                                "flags": 1,
                                "attributes": [{"key": "http.status_code", "value": {"intValue": 503}}],
                            }
                        ]
                    }
                ],
            }
        ]
    }
    path = tmp_path / "otlp.json"
    path.write_text(json.dumps(export), encoding="utf-8")
    traces = load_traces(str(path))
    assert len(traces) == 1
    span = traces[0].spans[0]
    assert span.kind == "SPAN_KIND_CLIENT"
    assert span.status_code == "ERROR"
    assert span.resource_attributes["service.name"] == "payments"
    assert span.attributes["http.status_code"] == 503


def test_adversarial_configurations_are_rejected(collector_config: Callable[..., dict[str, Any]]) -> None:
    cases = [
        collector_config([{"name": "bad", "type": "mystery", "mystery": {}}]),
        collector_config(
            [
                {
                    "name": "evil-regex",
                    "type": "string_attribute",
                    "string_attribute": {
                        "key": "url.path",
                        "values": ["(a+)+$"],
                        "enabled_regex_matching": True,
                    },
                }
            ]
        ),
        collector_config(
            [
                {"name": "duplicate", "type": "always_sample"},
                {"name": "duplicate", "type": "always_drop"},
            ]
        ),
        collector_config(
            [
                {
                    "name": "composite",
                    "type": "composite",
                    "composite": {
                        "max_total_spans_per_second": 100,
                        "policy_order": ["sample"],
                        "composite_sub_policy": [{"name": "sample", "type": "always_sample"}],
                        "rate_allocation": [{"policy": "sample", "percent": 101}],
                    },
                }
            ]
        ),
    ]
    for case in cases:
        with pytest.raises(InputError):
            _compile(case)


def test_malformed_yaml_is_rejected(tmp_path: Any) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("processors: [unclosed\n", encoding="utf-8")
    with pytest.raises(InputError, match="malformed document"):
        load_document(str(path))


def test_late_span_finding_and_summary_attribution(
    collector_config: Callable[..., dict[str, Any]],
    make_trace: Callable[..., dict[str, Any]],
    write_yaml: Callable[..., str],
) -> None:
    config = collector_config([{"name": "sample-all", "type": "always_sample"}], decision_wait="1s")
    late = {
        "span_id": "bbbbbbbbbbbbbbbb",
        "name": "late",
        "kind": "SPAN_KIND_CLIENT",
        "status": {"code": "OK"},
        "start_time_unix_nano": 5_000_000_000,
        "end_time_unix_nano": 5_100_000_000,
        "arrival_unix_nano": 6_000_000_000,
        "attributes": {},
        "resource_attributes": {},
    }
    trace = make_trace("8888888888888888")
    trace["spans"].append(late)
    settings, policies = _compile(config)
    loaded = load_traces(write_yaml({"traces": [trace]}, "traces.yaml"))
    summary_input, findings = evaluate(settings, policies, tuple(loaded))
    assert any(item.rule_id == "TC0008" for item in findings)
    assert summary_input.late_spans == 1

    from baysoz_tailcanon.report import build_summary

    summary = build_summary(summary_input, findings)
    assert summary["attribution"] == ATTRIBUTION
    assert summary["counts"]["sampled"] == 1


def test_negative_span_duration_is_an_error(
    collector_config: Callable[..., dict[str, Any]],
    make_trace: Callable[..., dict[str, Any]],
) -> None:
    config = collector_config([{"name": "sample-all", "type": "always_sample"}])
    span = make_trace("9999999999999999")["spans"][0]
    span["start_time_unix_nano"] = 2_000_000_000
    span["end_time_unix_nano"] = 1_000_000_000
    _summary, findings = _run(config, [make_trace("9999999999999999", spans=[span])])
    assert any(item.rule_id == "TC0015" and item.level == Level.ERROR for item in findings)


def test_cli_fail_on_warning(
    collector_config: Callable[..., dict[str, Any]],
    write_yaml: Callable[..., str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    config = collector_config([{"name": "errors", "type": "status_code", "status_code": {"status_codes": ["ERROR"]}}])
    code = main(
        [
            "validate",
            "--config",
            write_yaml(config, "config.yaml"),
            "--fail-on",
            "warning",
        ]
    )
    assert code == 1
    assert ATTRIBUTION in capsys.readouterr().out
