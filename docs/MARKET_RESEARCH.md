# Market research — Baysöz Labs <baysozlabs@proton.me>

Research date: 2026-11-26. Live data was mined with `gh search repos` and
`gh search issues` from the authenticated Baysöz Labs GitHub account, then checked against
`/home/runner/work/_temp/existing-repos.json` to avoid redundant utilities.

## 1. Live ecosystem signal

`gh search repos --topic observability --stars ">1000" --sort stars` returned a market where
observability is dominated by very large platforms rather than policy conformance tooling:

| Repository | Stars | Positioning |
| --- | ---: | --- |
| `netdata/netdata` | 81,654 | Full-stack metrics, logs, traces, flows, 2000+ integrations |
| `langfuse/langfuse` | 37,885 | OpenTelemetry-native AI/agent observability |
| `SigNoz/signoz` | 32,747 | OTel-native APM, logs, traces, RUM |
| `pranshuparmar/witr` | 23,453 | Process/port/file provenance CLI |
| `jaegertracing/jaeger` | 23,449 | Distributed tracing platform |
| `openobserve/openobserve` | 23,192 | Unified logs/metrics/traces with ClickHouse |
| `vectordotdev/vector` | 22,977 | Observability data pipeline |
| `elastic/kibana` | 21,399 | APM UI and tail-sampling settings |
| `thanos-io/thanos` | 14,291 | Prometheus long-term storage |
| `grafana/pyroscope` | 11,741 | Continuous profiling |
| `ClickHouse/ClickStack` | 10,080 | Unified ClickHouse observability backend |

The high-star centres of gravity are collectors, backends and UIs. They ingest telemetry but
do not provide an offline, deterministic oracle for the *configuration logic* that decides
which telemetry survives. That is the gap `baysoz-tailcanon` occupies.

## 2. Live pain points from open issues

`gh search issues "tail sampling" --state open` surfaced a dense cluster of active work in
`elastic/kibana`: #302255, #302256, #302258, #302259, #302260, #302262, #302263, #302264,
#305309, #305488, #305489, #305490. These are not cosmetic requests.

* **#302255 `[APM] Managed tail sampling API`** asks for `read`, `validate`, `save` and
  `disable` routes. Its "Still open" section explicitly asks whether a policy list without a
  catch-all is valid: unmatched traces are dropped, and an empty list is rejected.
* **#305309 `Warn when a tail-sampling policy set drops client or producer spans`** states that
  dropping `CLIENT`/`PRODUCER` spans breaks service-map edges; that `rate_limiting`,
  `bytes_limiting` and `composite` limits apply per collector replica; and that absence of a
  catch-all silently drops unmatched traces.
* **#305488 `Tail-sampling API contract`** separates outer-shape validation from real policy
  validation and notes that normalization and hashing belong to the control API — evidence
  that deterministic, shared validation logic is needed *before* UI state is saved.
* **#302263 `Managed tail sampling monitoring`** confirms operators need visibility into the
  effects of sampling after rollout.

`gh search issues "OpenTelemetry exemplars"` and `"trace sampling"` also returned open work in
`lindb/lindb` (#999), `AiHub-Ecosystem/aihub-be` (#871) and `elastic/kibana` (#305488), showing
that sampling correctness remains an active 2026 concern across independent projects.

`gh search issues "log schema drift"` produced mostly unrelated results, which is itself useful:
generic drift tooling is crowded, but tail-sampling policy conformance is not.

## 3. Non-redundancy against existing Baysöz Labs portfolio

The 42-repo portfolio file contains mature offline oracles for adjacent signals:

* `baysoz-metriccanon` — metric semantic conformance (units, histograms, temporality).
* `baysoz-tracecontinuity` — W3C trace-context propagation continuity.
* `baysoz-queryoracle` — PromQL conformance.
* `baysoz-alertpath-oracle` — Alertmanager route reachability.
* `baysoz-burnlattice` — SLO burn-rate policy compilation.
* `baysoz-cardinalis` — cardinality risk estimation.
* `baysoz-otelgate` — static Collector config policy linting.
* `baysoz-profilediff` — pprof differential regression.
* `baysoz-corelattice` — eBPF CO-RE/BTF drift.

None evaluates **tail-sampling decisions over traces**. `baysoz-otelgate` validates general
Collector configuration shape and policy rules; it does not simulate token buckets, decision
combination, shard inflation, late spans or service-map edge loss. `baysoz-tracecontinuity`
checks propagation, not sampling. `baysoz-metriccanon` covers metrics, not trace retention.
`baysoz-tailcanon` is therefore complementary, not a rename or trivial derivative.

## 4. Why this is genuinely needed and non-trivial

Tail sampling is stateful, order-sensitive and deployment-sensitive:

1. The Collector combines decisions globally: any `drop` or inverted-not-sample wins; a
   `sample` vote samples; everything else is not sampled. A config can "look right" and still
   discard most traffic.
2. `num_shards` divides rate limits across shards, while replicas each enforce their own copy.
   Aggregate throughput can be `replicas x shards` times the configured number.
3. Late spans can be sampled a second time after the decision cache expires.
4. Dropping exit spans quietly removes service topology without failing config validation.
5. OTTL conditions and regex attributes are user-controlled input; unbounded patterns are a
   denial-of-service risk inside an observability control plane.

A production-grade tool must model all five deterministically, emit machine-readable findings,
and refuse to guess when input is malformed. That is the design mandate here.

## 5. Product decision

Selected: **`baysoz-tailcanon`**, Python 3.13+, packaged with `uv`, dependency footprint limited
to `PyYAML`. It is a deep production CLI/library for systems-observability with:

* 18 validated tail-sampling policy types plus a bounded OTTL subset;
* FNV-1a shard routing and deterministic token-bucket simulation;
* static topology, catch-all, shadowing, buffer and replica-shard findings;
* normalized OTLP/JSON ingestion with strict safety limits;
* SARIF 2.1.0 and JSON outputs with Baysöz Labs attribution.

Attribution: Baysöz Labs <baysozlabs@proton.me>.
