# baysoz-tailcanon

Baysöz Labs <baysozlabs@proton.me> · deterministic offline tail-sampling conformance oracle

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-tailcanon/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-tailcanon/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-orange.svg)](https://sarifweb.azurewebsites.net/)

`baysoz-tailcanon` validates OpenTelemetry Collector `tail_sampling` policy sets **offline**
and simulates them against real trace corpora. It catches the failure modes production SREs
actually hit: missing catch-all policies, dropped client/producer spans that erase service-map
edges, rate limits silently multiplied by replicas and shards, late spans that receive a second
sampling decision, unsafe regexes, invalid composite allocations, and decision-order shadows.
It emits deterministic SARIF 2.1.0 and JSON reports suitable for CI enforcement.

Attribution: **Baysöz Labs** <baysozlabs@proton.me>.

## Install

```bash
uv venv
uv pip install -e .
uv run baysoz-tailcanon --version
```

Requirements: Python 3.13+, `PyYAML`, zero services, zero daemons, zero local LLMs.

## Architecture

```text
Collector YAML/JSON ──> loader ──> policy compiler ──> static oracle ─────────┐
                                                                             ├──> SARIF 2.1.0
OTLP JSON / normalized ─> loader ─> trace normalizer ─> deterministic engine ─┘    + JSON summary
                                      │
                                      └──> FNV-1a shard routing, token buckets,
                                           decision combination, late-span checks
```

Detailed design: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
Market justification: [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md).

## Quick start

`config.yaml`:

```yaml
processors:
  tail_sampling:
    decision_wait: 10s
    num_shards: 2
    policies:
      - name: keep-errors
        type: status_code
        status_code: {status_codes: [ERROR]}
      - name: sample-all
        type: always_sample
```

`traces.yaml`:

```yaml
traces:
  - trace_id: 0123456789abcdef
    spans:
      - span_id: aaaaaaaaaaaaaaaa
        name: GET /checkout
        kind: SPAN_KIND_SERVER
        status: {code: OK}
        start_time_unix_nano: 1000000000
        end_time_unix_nano: 1100000000
        arrival_unix_nano: 1200000000
        attributes: {service.name: checkout}
```

```bash
uv run baysoz-tailcanon validate --config config.yaml
uv run baysoz-tailcanon evaluate --config config.yaml --traces traces.yaml \
  --sarif results.sarif --json summary.json --fail-on warning
```

## Real CLI output

```text
baysoz-tailcanon 1.0.0
attribution: Baysöz Labs <baysozlabs@proton.me>
traces: 1 | sampled: 1 | dropped: 0 | not_sampled: 0 | late_spans: 0
effective_sample_rate: 1.0
  findings: 0 (zero defects)
```

`--version` and `--help` also print `Baysöz Labs <baysozlabs@proton.me>`.

## What is covered

| Area | Deterministic checks |
| --- | --- |
| Decision semantics | Collector drop/invert/sample precedence, `sample_on_first_match` reachability |
| Reachability | Missing catch-all, composite without trailing `always_sample` |
| Topology loss | `drop`/`not` policies removing `CLIENT` or `PRODUCER` spans |
| Limits | `rate_limiting`, `bytes_limiting`, composite allocation, shard and replica inflation |
| Timing | `decision_wait`, late spans, negative span durations, buffer pressure |
| Policy types | 18 validated types including a bounded OTTL subset |
| Input safety | Size limits, hex trace IDs, safe regex compilation, nested-quantifier rejection |

Unsupported OTTL syntax is rejected with a finding; it is never guessed or silently ignored.

## CI enforcement

```bash
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
uv run baysoz-tailcanon evaluate --config config.yaml --traces traces.yaml \
  --sarif tailcanon.sarif --fail-on warning
```

## Security

See [SECURITY.md](SECURITY.md). Report issues to <baysozlabs@proton.me>.

## License

MIT — [LICENSE](LICENSE). Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>.
