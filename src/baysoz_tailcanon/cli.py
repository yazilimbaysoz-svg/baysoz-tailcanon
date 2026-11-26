"""Baysöz Labs <baysozlabs@proton.me> — command line interface."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .errors import InputError
from .evaluator import evaluate
from .loader import extract_tail_sampling_config, load_document, load_traces
from .model import DEFAULT_ATTRIBUTION, Finding, Level
from .policy import analyze_static, compile_policies
from .report import REPOSITORY_URL, build_sarif, build_summary, dumps

VERSION_LINE = f"baysoz-tailcanon {__version__} — Baysöz Labs <baysozlabs@proton.me>"
EPILOG = (
    f"Attribution: {DEFAULT_ATTRIBUTION}\n"
    f"Repository: {REPOSITORY_URL}\n"
    "Deterministic offline tail-sampling conformance oracle."
)
_LEVEL_ORDER = {Level.NOTE: 0, Level.WARNING: 1, Level.ERROR: 2}


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI parser with Baysöz Labs attribution in help output."""
    parser = argparse.ArgumentParser(
        prog="baysoz-tailcanon",
        description=("Offline OpenTelemetry tail-sampling policy oracle by Baysöz Labs <baysozlabs@proton.me>."),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=VERSION_LINE)
    commands = parser.add_subparsers(dest="command", required=True)

    validate = commands.add_parser(
        "validate",
        help="Validate a tail_sampling policy set without telemetry",
        description=f"Static policy validation — {DEFAULT_ATTRIBUTION}",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_common(validate)
    validate.set_defaults(handler=_validate)

    evaluate_command = commands.add_parser(
        "evaluate",
        help="Simulate policies against a trace corpus and emit SARIF",
        description=f"Deterministic trace simulation — {DEFAULT_ATTRIBUTION}",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    _add_common(evaluate_command)
    evaluate_command.add_argument(
        "--traces", required=True, help="Normalized traces JSON/YAML or OTLP resourceSpans JSON"
    )
    evaluate_command.add_argument("--json", dest="json_path", help="Write evaluation summary JSON")
    evaluate_command.set_defaults(handler=_evaluate)
    return parser


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--config", required=True, help="Collector config or raw tail_sampling block")
    parser.add_argument("--replicas", type=int, default=1, help="Collector replica count for limit inflation warnings")
    parser.add_argument("--sarif", help="Write SARIF 2.1.0 report to this path")
    parser.add_argument(
        "--fail-on",
        choices=("note", "warning", "error"),
        default="error",
        help="Minimum finding level that fails the command",
    )
    parser.add_argument("--quiet", action="store_true", help="Suppress the text summary")


def _write(path: str | None, payload: str) -> None:
    if path is None:
        return
    if path == "-":
        sys.stdout.write(payload)
        return
    target = Path(path)
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(payload, encoding="utf-8")
    except OSError as exc:
        raise InputError(f"{path}: cannot write report: {exc}") from exc


def _sort_findings(findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    return tuple(sorted(findings, key=lambda item: (item.rule_id, item.level.value, item.message)))


def _render_findings(findings: tuple[Finding, ...]) -> str:
    if not findings:
        return "  findings: 0 (zero defects)"
    lines = [f"  findings: {len(findings)}"]
    for finding in findings[:12]:
        lines.append(f"  [{finding.level.value.upper()}] {finding.rule_id} {finding.message} ({finding.policy_path})")
    if len(findings) > 12:
        lines.append(f"  ... {len(findings) - 12} additional findings in the report")
    return "\n".join(lines)


def _render_summary(summary: dict[str, Any] | None, findings: tuple[Finding, ...]) -> str:
    lines = [f"baysoz-tailcanon {__version__}", f"attribution: {DEFAULT_ATTRIBUTION}"]
    if summary is not None:
        counts = summary["counts"]
        lines.append(
            "traces: {traces} | sampled: {sampled} | dropped: {dropped} | "
            "not_sampled: {not_sampled} | late_spans: {late_spans}".format(**counts)
        )
        lines.append(f"effective_sample_rate: {summary['effective_sample_rate']}")
    lines.append(_render_findings(findings))
    return "\n".join(lines)


def _should_fail(findings: tuple[Finding, ...], fail_on: str) -> int:
    threshold = _LEVEL_ORDER[Level(fail_on)]
    return int(any(_LEVEL_ORDER[item.level] >= threshold for item in findings))


def _load_policies(args: argparse.Namespace) -> tuple[Any, tuple[Finding, ...]]:
    if args.replicas < 1:
        raise InputError("--replicas must be at least 1")
    document = load_document(args.config)
    config = extract_tail_sampling_config(document)
    settings, policies = compile_policies(config, args.replicas)
    return (settings, policies), analyze_static(settings, policies)


def _validate(args: argparse.Namespace) -> int:
    _loaded, findings = _load_policies(args)
    findings = _sort_findings(findings)
    _write(args.sarif, dumps(build_sarif(findings, __version__)))
    if not args.quiet:
        sys.stdout.write(_render_summary(None, findings) + "\n")
    return _should_fail(findings, args.fail_on)


def _evaluate(args: argparse.Namespace) -> int:
    (settings, policies), static_findings = _load_policies(args)
    traces = load_traces(args.traces)
    summary, evaluation_findings = evaluate(settings, policies, tuple(traces))
    findings = _sort_findings(static_findings + evaluation_findings)
    report = build_summary(summary, findings)
    _write(args.sarif, dumps(build_sarif(findings, __version__)))
    _write(args.json_path, dumps(report))
    if not args.quiet:
        sys.stdout.write(_render_summary(report, findings) + "\n")
    return _should_fail(findings, args.fail_on)


def main(argv: Sequence[str] | None = None) -> int:
    """Run the CLI and return a deterministic exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.handler(args))
    except InputError as exc:
        sys.stderr.write(f"baysoz-tailcanon: {exc}\n")
        sys.stderr.write(f"attribution: {DEFAULT_ATTRIBUTION}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
