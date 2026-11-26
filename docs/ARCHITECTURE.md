# Architecture — Baysöz Labs <baysozlabs@proton.me>

## Purpose

`baysoz-tailcanon` is a zero-service, deterministic conformance oracle for OpenTelemetry
Collector `tail_sampling` policies. It never contacts a collector, backend or LLM. Every result
is a pure function of the configuration document, the telemetry corpus and the replica count.

Attribution: **Baysöz Labs** <baysozlabs@proton.me>.

## Module map

```text
src/baysoz_tailcanon/
  __init__.py       version and package attribution
  __main__.py       python -m entry point
  cli.py            argparse commands, exit codes, report writing
  model.py          Span, Trace, Decision, Finding, Summary
  durations.py      OTel duration parsing with strict units
  errors.py         typed input errors
  loader.py         JSON/YAML loading, config extraction, OTLP normalization
  safety.py         bounded regex and value-length guards
  ottl.py           tokenizer, parser and evaluator for a declared OTTL subset
  policy.py         settings/policy compiler and static oracle
  evaluator.py      trace simulation, decision combination, stateful buckets
  report.py         SARIF 2.1.0 and JSON serializers
```

## Data flow

1. **Load.** `loader.load_document` caps input at 32 MiB and parses JSON or YAML with
   `yaml.safe_load`. `extract_tail_sampling_config` accepts either a full Collector config
   (`processors.tail_sampling`) or a raw block containing `policies`.
2. **Normalize.** `loader.load_traces` accepts either the project's normalized `traces` schema
   or OTLP JSON `resourceSpans`. Attribute arrays, numeric span kinds, numeric status codes and
   string nanosecond timestamps are converted once. Trace IDs must be 16 or 32 hex characters.
3. **Compile.** `policy.compile_policies` validates processor settings, recursively compiles
   every policy node, rejects unknown types and duplicate names, and compiles regex/OTTL helpers.
   Unsupported constructs are rejected, never stubbed.
4. **Static oracle.** `policy.analyze_static` produces findings for missing catch-all policies,
   exit-span loss, replica-shard limit inflation, deprecated inverted decisions, unreachable
   drop policies, composite capacity gaps and trace-buffer pressure.
5. **Simulate.** `evaluator.evaluate` sorts traces by `(arrival_ns, trace_id)`, routes each trace
   to `FNV-1a(trace_id) % num_shards`, evaluates every top-level policy, and combines votes.
6. **Report.** `report.build_sarif` emits SARIF 2.1.0; `report.build_summary` emits JSON. Both
   include Baysöz Labs attribution. `--fail-on` maps finding levels to CI exit codes.

## Decision combination

The evaluator implements the Collector decision order documented by the tail sampling processor:

```text
DROPPED or INVERT_NOT_SAMPLED        -> not sampled
SAMPLED                              -> sampled
INVERT_SAMPLED with no NOT_SAMPLED   -> sampled
everything else                      -> not sampled
```

`sample_on_first_match` stops evaluation at the first non-`NOT_SAMPLED` vote; the static oracle
warns when a later `drop` policy becomes unreachable under that mode.

## Stateful policies

`rate_limiting` consumes one token per trace span. `bytes_limiting` consumes the canonical JSON
size of the trace; this is explicitly an estimate, not the Collector's protobuf byte count.
`composite` allocates a per-sub-policy share of `max_total_spans_per_second` using
`rate_allocation` percentages. Each shard owns `sustained / num_shards` tokens and a configured
burst capacity. Replicas are represented in findings and metrics, not simulated as separate
processes, because each replica independently enforces the same configured budget.

## Bounded OTTL subset

Supported paths: `span.attributes["k"]`, `resource.attributes["k"]`,
`spanevent.attributes["k"]`, `span.name`, `span.kind`, `kind`, `status.code`, `spanevent.name`,
`span.trace_state`, `span.flags`. Supported operators: `==`, `!=`, `>`, `>=`, `<`, `<=`, with
`and`, `or`, `not` and parentheses. Conditions longer than 1024 characters, more than 100
conditions per group, or any unsupported syntax are rejected with `TC0010`.

## Safety and determinism

* Regex patterns are capped at 512 characters; nested quantifiers such as `(a+)+` are rejected.
* Attribute strings are capped at 4096 characters.
* At most 100,000 spans and 20,000 traces are accepted.
* FNV-1a, token buckets and sorting use integer/float arithmetic with fixed ordering.
* All reports are serialized with sorted keys and UTF-8 text.

## Extension points

New policy types must be added to `KNOWN_TYPES`, compiled in `compile_policy`, evaluated in
`evaluate_policy`, and covered by adversarial tests. Any feature that cannot be evaluated
exactly must be rejected with a finding instead of approximated silently.

Attribution: Baysöz Labs <baysozlabs@proton.me>.
