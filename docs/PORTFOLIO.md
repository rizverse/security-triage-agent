# Portfolio evidence

## Demo media

[Animated walkthrough](media/demo-triage.gif) · [Final report](media/demo-report.png) · [Demo trace](media/demo-trace.png)

Captured locally using the shipped app, the offline mock, and the bundled phishing URL sample. The walkthrough holds four views from a single run. For the live timeline capture, the browser briefly held the real final SSE event so the steps could be read. The sample, tool events, report, and trace came from the backend. The walkthrough timings are for presentation.

## Quickstart verification

On Windows with Git 2.56.0, Python 3.12.2, uv 0.13.9, Node.js 22.19.0, npm 10.9.3, and Chrome already installed, the [quickstart](../README.md#offline-demo-quickstart) took **77.58 seconds**. A fresh GitHub checkout on a local drive used empty uv and npm caches. The clock started before clone and stopped after Chromium observed the SSH sample's ATT&CK link and the opened demo trace. Dependency setup ran concurrently in two processes. The clock included dependency downloads, dev-server startup, and first-page compilation. The measurement excluded prerequisite installation and GitHub authentication.

## Measured results

- Offline evaluation of 34 synthetic alerts yielded 68/68 valid reports across the cold and warm passes, 34/34 correct cold verdicts, and 20/20 hits on positive ATT&CK cases. All four injection pairs preserved the verdict and tool behavior. The warm pass saved 16,022 mock tokens. [Scorecard and denominators](EVALS.md)
- The local mixed workload hit the exact cache 9 times and the semantic cache 2 times across 19 requests. This saved 6,161 tokens (58.85%), from 10,469 to 4,308, with zero false hits in that workload. Mock cost was $0. Applying illustrative rates of $1 input and $4 output per million tokens to the saved usage yields $0.010886 in hypothetical savings. Reproduce from `backend/` with `uv run --locked python -m scripts.bench_cache`.
- The local k6 workload measured 24 requests at four concurrent users with zero errors. Cache-hit p50/p95 was 10.02/498.07 ms. Cache-miss p50/p95 was 2,666.85/3,032.83 ms. Production verification exercised health, readiness, sample streaming, report and demo trace navigation, and private route denial. [Workload and production smoke results](RUNBOOK.md)

## Résumé bullets

- Built a FastAPI and Next.js security triage dashboard with streamed execution and evidence-linked reports. The offline regression suite produced 68/68 valid reports across 34 synthetic alerts and preserved verdict and tool behavior in all four prompt-injection pairs.
- Implemented an exact and pgvector semantic report cache with indicator guards. A 19-run local mock benchmark reduced token usage by 58.85% with zero false hits in the tested workload.
- Deployed the dashboard and API to Vercel with separate Neon preview and production branches. Verified the public sample-to-trace workflow in production and measured a 498 ms cache-hit p95 over 12 local cache-hit requests in a four-user load test.
