# Security policy — Baysöz Labs <baysozlabs@proton.me>

Attribution: **Baysöz Labs** <baysozlabs@proton.me>.

## Scope

`baysoz-tailcanon` processes observability control-plane configuration and trace exports. It is
designed to run offline in CI and on operator workstations. It does not start services, open
sockets, spawn subprocesses, load local models or execute OTTL outside its declared subset.

## Threat model and controls

| Threat | Control |
| --- | --- |
| Catastrophic regex backtracking | Patterns capped at 512 characters; nested quantifiers such as `(a+)+` rejected before compilation; matched values capped at 4096 characters |
| Malicious YAML/JSON | `yaml.safe_load` only; 32 MiB document cap; typed validation of every field |
| Resource exhaustion from telemetry | 100,000 span and 20,000 trace caps; bounded policy/condition counts |
| Path traversal in reports | Report paths are explicit CLI arguments and are never derived from config content |
| Silent semantic drift | Unknown policy types and unsupported OTTL syntax are hard errors; decisions follow documented Collector order |
| Secret leakage | No credential reading, environment dumping or network access; reports contain only policy names, paths and messages |
| Unsafe deserialization | No `pickle`, `eval`, `exec`, dynamic imports from input or shell invocation |

## Reporting vulnerabilities

Email <baysozlabs@proton.me> with a minimal reproducer. Do not open public issues for
exploitable details. Baysöz Labs responds to validated reports with a patch and changelog entry.

## CI security gates

Every release must pass:

```bash
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
```

SARIF findings from the tool itself are treated as release blockers when `--fail-on` is set to
`error` or `warning`.
