# Plan — Baysöz Labs <baysozlabs@proton.me>

## Mission

Deliver a non-redundant, production-grade systems-observability CLI/library that validates
OpenTelemetry tail-sampling policy sets offline and enforces the result in CI via SARIF.

Attribution: **Baysöz Labs** <baysozlabs@proton.me>.

## Phase 1 — Evidence and selection (complete)

* Inspected all 42 entries in `existing-repos.json`.
* Mined live GitHub repositories with `gh search repos --topic observability --stars ">1000"`.
* Mined live open issues with `gh search issues` for "tail sampling", "OpenTelemetry exemplars",
  "trace sampling" and "log schema drift".
* Selected tail-sampling policy conformance because Kibana issues #302255, #305309 and #305488
  show unresolved validation, catch-all, topology-loss and replica-limit requirements, while
  the existing portfolio has no tail-sampling oracle.

## Phase 2 — Implementation (complete)

* Python 3.13+ package under `src/baysoz_tailcanon/`, installed with `uv`.
* Validated 18 policy types and a bounded OTTL subset.
* Deterministic trace normalization for both a compact schema and OTLP JSON `resourceSpans`.
* Shard-aware token buckets, decision combination, late-span and clock-skew checks.
* SARIF 2.1.0 and JSON reporting, CLI `validate`/`evaluate`, and `--fail-on` CI gating.

## Phase 3 — Quality gates (complete)

Required commands, executed from the project root:

```bash
uv venv
uv pip install -e .
uv pip install pytest
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

Acceptance: all tests pass; `ruff` and `semgrep` report zero findings. Any failure is fixed in
code, not suppressed by broad ignores.

## Phase 4 — Supreme Grand Jury Tribunal (complete)

Live adversarial execution against malformed config, unknown policy types, nested-regex patterns,
duplicate names, invalid composite budgets, negative durations, late spans, OTLP numeric kinds,
replica-shard inflation and exit-span drop policies. Verdicts are recorded in `CHANGELOG.md`.

## Phase 5 — Release

* Publish `yazilimbaysoz-svg/baysoz-tailcanon` with crisp description and topics.
* Write the showcase result JSON without touching other showcase files.
