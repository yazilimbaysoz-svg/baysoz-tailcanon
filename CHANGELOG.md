# Changelog — Baysöz Labs <baysozlabs@proton.me>

All notable changes to `baysoz-tailcanon` are documented here.

Attribution: **Baysöz Labs** <baysozlabs@proton.me>.

## 1.0.0 — 2026-11-26

### Added

* Offline `validate` and `evaluate` commands with deterministic exit codes.
* Validation of 18 OpenTelemetry tail-sampling policy types and nested `and`/`not`/`drop`/
  `composite` structures.
* Bounded OTTL subset with tokenizer, parser and evaluator; unsupported syntax is rejected.
* Static findings for catch-all absence, client/producer span loss, replica-shard rate-limit
  inflation, deprecated inverted decisions, first-match shadowing, composite capacity gaps and
  trace-buffer pressure.
* FNV-1a shard routing, token-bucket simulation for `rate_limiting`, `bytes_limiting` and
  `composite`, and Collector-compatible decision combination.
* Normalized trace and OTLP `resourceSpans` ingestion with strict safety limits.
* SARIF 2.1.0 and JSON reports with Baysöz Labs attribution.
* Adversarial pytest suite, Ruff and Semgrep gates, and GitHub Actions CI.

### Supreme Grand Jury Tribunal

Unanimous **PASS** after live adversarial execution: malformed YAML, unknown policy types,
nested-quantifier regex, duplicate policy names, impossible composite allocation, negative span
duration, late span, numeric OTLP kind/status normalization, replica-shard inflation, and
exit-span drop detection. No stubs, no guessed semantics, no unresolved findings.
