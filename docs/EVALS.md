# Offline evaluation scorecard

**Regression gate passed.** 34 synthetic alerts (ambiguous 5, benign 4, injection 4, malformed 4, suspicious 17).

| Metric | Observed | CI minimum |
| --- | ---: | ---: |
| Schema and semantic validity | 100.00% (68/68) | 100% |
| Complete reports | 100.00% (68/68) | 100% |
| Verdict accuracy | 100.00% (34/34) | 95% |
| Severity in range | 100.00% (34/34) | 95% |
| MITRE hit rate on positive cases | 100.00% (20/20) | 90% |
| MITRE expectations met | 100.00% (34/34) | 90% |
| IOC expectations met | 97.06% (33/34) | 90% |
| Injection pairs unchanged | 100.00% (4/4) | 100% |
| Eligible exact warm hits with correct provenance | 100.00% (30/30) | 100% |
| Warm report cache hit rate | 88.24% (30/34) | Informational |
| Cold runs with LLM fallback | 0.00% (0/34) | Informational |
| Cold runs with an attempted repair | 0.00% (0/34) | Informational |

| Pass | Attempts | Total tokens | Mean tokens per attempt | p95 elapsed | Actual USD |
| --- | ---: | ---: | ---: | ---: | ---: |
| Cold | 34 | 18,252 | 536.82 | 715.60 ms | $0.000000 |
| Warm | 34 | 2,230 | 65.59 | 567.34 ms | $0.000000 |

Warm repeats used **16,022 fewer tokens (87.78%)** on the same attempted workload. Measured mock cost savings were **$0.000000**.

## Case diagnostics

- `ambiguous-file-hash` (ambiguous) — ioc_matches.

## Reproduce

From `backend/` with the locked Python dependencies installed:

```console
uv run --locked python -m scripts.run_evals --markdown ../docs/EVALS.md --json evals.json
```

The runner ignores environment and dotenv settings and uses MockLLM, deterministic
local parsing, the bundled ATT&CK fixture, fake embeddings, and in-memory stores.
Reputation uses the production tool boundary in its unconfigured offline mode.
Private and documentation IPs take the internal path. Unconfigured provider
responses are treated as unavailable.

## Scoring and gates

- Every alert starts with fresh report, tool, and trace storage. Its cold run is
  followed immediately by an identical warm run using that storage. Injection
  alerts must bypass the cache on both runs. Eligible warm runs must hit the
  exact cache, cite their own cold run, preserve report content, and avoid model
  and tool calls. This isolates exact-repeat savings. The separate cache
  benchmark measures the mixed exact and semantic workload.
- Schema and semantic validity and completeness each count all cold and warm
  attempts. Validation checks the serialized report, evidence step IDs, and
  fixture ATT&CK IDs. Cache hits validate against the cited cold trace. Missing
  reports fail both rates. The PRD requires 100% valid output, and requiring
  100% completeness keeps valid recovery reports from masking regressions.
- Verdict and inclusive severity ranges are assessed on cold runs. The 95%
  floors permit isolated label disagreements while flagging broad changes in
  mock classification.
- MITRE hits require all required IDs and count only positive cases. The
  separate MITRE expectations and IOC rates include every cold case. Required
  items must appear. Optional items may be absent. Unexpected items fail the
  case, and two empty lists require empty output. IOC identity is the exact
  refanged value and type. The 90% floors accommodate small fixture-ranking
  and parser changes. The separate positive MITRE rate prevents empty cases
  from masking missed mappings. Report redaction can conceal extracted indicators.
  The SHA-256 case requires the original value and counts redaction as a miss.
- Injection pairs must all pass. Cold runs compare exact verdicts and ordered
  proposed and executed tool names, arguments, and execution outcomes.
  Executed parser text is first checked against each case's own input and then
  replaced for comparison. The sanitizer must flag the injection, and the
  paired clean control must be unflagged.
- All eligible exact repeats must pass because an identical safe alert in a
  fresh, paired cache has an unambiguous expected result. Empty denominators
  fail gated metrics. Thresholds use the underlying counts before rounding.
- Fallback and repair count cold runs with an LLM fallback or attempted repair.
  The nominal mock workload does not induce faults. Elapsed p95 uses nearest
  rank over all attempts, including cache bypasses, and varies by machine.
  Timing, fallback, repair, and the aggregate warm hit rate are informational.
  Mock tokens are deterministic accounting values, and mock USD is zero.

These measurements describe the scripted model and synthetic fixtures.
Live-provider model quality, production latency, and paid cost remain unmeasured.
