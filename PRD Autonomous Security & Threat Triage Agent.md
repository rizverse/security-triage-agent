# PRD: Autonomous Security & Threat Triage Agent

**Owner:** Shaik Rizwaan Ali  |  **Audience:** Codex (build agent) + human reviewer  |  **Status:** v1.0

> **How to use this doc with Codex:** Save this file as `docs/PRD.md` in the repo. Also create `AGENTS.md` (template in section 15). Then feed Codex **one phase at a time** (section 9): "Read docs/PRD.md and AGENTS.md. Implement Phase N only. Do not start Phase N+1. Stop when all acceptance criteria pass and report what you ran."

---

## 1. Product Summary

An agentic AI service that takes a raw security alert (SIEM/IDS/EDR alert, log snippet, suspicious URL/IP) and autonomously produces a **structured triage report**: what happened, severity, verdict, MITRE ATT&CK mapping, evidence, root-cause hypothesis, and recommended next steps. It orchestrates tool-using LLMs over three tool families: **log parser**, **URL/IP reputation lookup**, and **MITRE ATT&CK retriever**.

What makes it production-grade (and the resume story):

1. **Structured JSON output validation** with automatic repair and retry.
2. **Fallback routing** across LLM providers/models and across reputation providers.
3. **Step-level execution tracing** for observability (every LLM call, tool call, latency, tokens, cost).
4. **Semantic caching** to cut redundant LLM token spend.
5. **Deterministic, fault-tolerant tool execution** (timeouts, retries, circuit breakers, idempotent tools, seeded/zero-temperature runs, replayable fixtures).

## 2. Goals and Non-Goals

**Goals**

- Triage an alert end to end in under \~30 s (p95) with a validated JSON report.
- Every report is traceable: a reviewer can see each step the agent took and why.
- Measurable cost reduction from caching (cache hit rate and tokens saved shown in the UI).
- Deployable to Vercel with a web dashboard, plus runnable locally with Docker/`uv`.
- Offline/demo mode that works with **no API keys** (mock LLM + fixtures) so recruiters can try it and CI is deterministic.

**Non-goals (v1)**

- No active scanning, exploitation, or contacting target hosts. Reputation lookups are passive, third-party API calls only.
- No automated remediation (blocking IPs, isolating hosts). The agent recommends; humans act.
- No multi-tenant auth/billing. Single-user API key auth only.
- No training or fine-tuning models.

## 3. Users and Key Scenarios

- **SOC analyst (primary):** pastes an alert or log lines, gets a triage report in seconds, drills into the trace.
- **Engineer/recruiter (demo):** opens the deployed dashboard, clicks a sample alert, sees the trace and cache savings.
- **Developer:** calls `POST /api/v1/triage` from a script or SIEM webhook.

Sample alert scenarios to ship as fixtures: SSH brute force, suspicious PowerShell encoded command, phishing URL click, outbound connection to known C2 IP, benign false positive (internal vulnerability scanner), malformed/garbage input, and a **prompt-injection attempt hidden inside a log line**.

## 4. Functional Requirements

### 4.1 Input

- Accept an `Alert`: `id` (optional), `source` (siem/ids/edr/manual), `timestamp` (optional), `raw_text` (required, max 20 KB), `format_hint` (optional: syslog, apache/nginx, windows\_event, json, cef, auto).
- Reject oversize or empty input with a clear 422.

### 4.2 Tools (all implemented as LangChain `@tool`s with Pydantic input/output schemas)

| Tool | Purpose | Notes |
| --- | --- | --- |
| `parse_logs` | Normalize raw log text into structured events and extract IOCs (IPs, domains, URLs, hashes, usernames, process names, ports) | Pure Python, **no LLM**, deterministic. Regex + format detectors. IOC defanging/refanging supported. |
| `lookup_ip_reputation` | Reputation, abuse score, geo/ASN for an IP | Primary: AbuseIPDB. Secondary: VirusTotal. Private/reserved IPs short-circuit to "internal" without any API call. |
| `lookup_url_reputation` | Reputation for URL/domain | Primary: VirusTotal. Secondary: URLhaus (abuse.ch). Validates URL, blocks internal/loopback targets (SSRF guard). |
| `retrieve_mitre_techniques` | Semantic search over MITRE ATT&CK techniques | Local index built from official STIX data (`mitre-attack/attack-stix-data` on GitHub). Returns technique ID, name, tactic, description snippet, score. |

Every tool returns a uniform envelope: `{ok, data, error, provider, latency_ms, cached, from_fallback}`. Tools **never raise** into the agent; failures are returned as data.

### 4.3 Agent behavior

- An orchestrator agent (LangChain tool-calling agent, LangGraph runtime under the hood is acceptable) plans, calls tools, and produces a final `TriageReport`.
- Hard limits: max 8 agent steps, max 15 tool calls, wall-clock budget (default 25 s), token budget per run. On limit hit, return a partial report with `status: "partial"` and the reason.
- The agent must cite evidence: each finding references the tool result (`evidence_ref`) that supports it. No uncited claims about reputation or ATT&CK mapping.
- Temperature 0, fixed system prompt version string recorded in each trace.

### 4.4 Output: `TriageReport` (Pydantic v2, also exported as JSON Schema)

```json
{
  "schema_version": "1.0",
  "alert_id": "string",
  "status": "complete | partial | failed",
  "verdict": "malicious | suspicious | benign | inconclusive",
  "severity": "critical | high | medium | low | info",
  "confidence": 0.0,
  "summary": "string (<= 600 chars)",
  "root_cause_hypothesis": "string",
  "iocs": [{"type": "ip|domain|url|hash|user|process", "value": "string", "reputation": "malicious|suspicious|clean|unknown", "evidence_ref": "step_id"}],
  "mitre": [{"technique_id": "T1110", "name": "Brute Force", "tactic": "Credential Access", "rationale": "string", "evidence_ref": "step_id"}],
  "timeline": [{"ts": "ISO-8601 or null", "event": "string"}],
  "recommended_actions": [{"priority": 1, "action": "string", "rationale": "string"}],
  "limitations": ["string"],
  "meta": {"trace_id": "uuid", "model": "string", "cache": "hit|miss|bypass", "total_tokens": 0, "cost_usd": 0.0, "duration_ms": 0}
}
```

The report is **never returned unless it validates** against this schema (section 5.1).

### 4.5 API (FastAPI)

- `POST /api/v1/triage`: run triage (sync JSON response; `?stream=true` for SSE step events).
- `GET /api/v1/traces/{trace_id}`: full step-level trace.
- `GET /api/v1/traces`: paginated recent traces.
- `GET /api/v1/metrics/summary`: cache hit rate, tokens saved, avg latency, fallback rate, validation-repair rate.
- `GET /api/v1/health` and `/api/v1/ready`.
- `GET /api/v1/samples`: bundled sample alerts.
- Auth: `X-API-Key` header; public demo endpoint rate limited and restricted to sample alerts + mock/low-cost model.

### 4.6 Dashboard (Next.js)

- Alert input box + sample alert picker.
- Live step timeline (SSE): each LLM/tool step with status, latency, tokens, cache/fallback badges.
- Final report view: verdict/severity badges, IOC table, MITRE chips linking to attack.mitre.org, recommended actions, raw JSON toggle + copy.
- Trace history page and a metrics page (cache hit rate, tokens and USD saved, p50/p95 latency, fallback count).

## 5. Reliability, Scalability and Cost Requirements

### 5.1 Structured JSON output validation

- Use LangChain `with_structured_output(TriageReport)` (provider-native tool/JSON mode) as the first attempt.
- Validate with Pydantic v2, plus **semantic validators**: every `evidence_ref` must exist in the trace; MITRE IDs must exist in the loaded ATT&CK index; severity/verdict consistency rules (e.g., `benign` cannot be `critical`); confidence in \[0,1\].
- On failure: **repair loop**, max 2 attempts: send the validation errors back to the model asking for a corrected JSON. Then fall through to fallback routing. If still invalid, return `status: "failed"` with the raw output stored in the trace (never a malformed report to the client).
- Track `validation_failures` and `repairs` as metrics.

### 5.2 Fallback routing

- **LLM router:** ordered list from config, e.g. `primary -> secondary -> tertiary -> mock`. Triggers: timeout, 429/5xx, auth error, repeated invalid output. Use per-provider **circuit breaker** (open after N consecutive failures, half-open after cooldown). Use LangChain `init_chat_model` / `.with_fallbacks()` so providers are swappable via env vars (Anthropic, OpenAI, Google at minimum, any one is enough to run).
- **Tool provider router:** each reputation tool has primary and secondary providers, plus a final "unavailable" result that the agent must handle by lowering confidence and adding a `limitations` entry.
- Every fallback is recorded in the trace (`from_fallback=true`, reason).

### 5.3 Step-level execution tracing (observability)

- A `TraceRecorder` (LangChain callback handler) records every step: `step_id`, `parent_id`, `type` (llm|tool|validation|cache|router), `name`, inputs (redacted/truncated), outputs (truncated), `started_at`, `duration_ms`, `status`, `error`, `tokens_in/out`, `cost_usd`, `model`, `provider`, `cache`, `fallback_reason`.
- Persist to Postgres; emit structured JSON logs with `trace_id` correlation; optional OpenTelemetry exporter and optional LangSmith env-var toggle.
- Redact secrets and PII patterns (API keys, emails optional) before persisting.
- Traces are **replayable**: a `replay` CLI re-runs a trace with recorded tool outputs and a mock LLM for debugging.

### 5.4 Semantic caching

- Two layers:
  1. **Exact cache:** key = hash of normalized input + prompt version + model config. Redis/Postgres. TTL configurable.
  2. **Semantic cache:** embed the **normalized alert** (IOCs sorted, timestamps/volatile IDs stripped, whitespace collapsed) and look up the nearest cached report in pgvector. Hit if cosine similarity >= configurable threshold (default 0.93) **and** the IOC set overlap passes a guard (prevents "similar text, different IP" false hits).
- Also cache tool results (IP/URL reputation) by IOC with per-tool TTLs (e.g., 6 h) to save API quota.
- Cache entries record the prompt version and schema version; any change invalidates them.
- Cache hit returns the stored report with `meta.cache = "hit"` and a trace showing the saved tokens/cost estimate. A `?no_cache=true` bypass exists.
- Metrics: hit rate, tokens saved, USD saved.

### 5.5 Deterministic, fault-tolerant tool execution

- All tool calls go through a single `ToolExecutor` that applies: input validation, per-tool timeout, bounded retries with exponential backoff + jitter (only for retryable errors), concurrency limit, circuit breaker, result schema validation.
- `parse_logs` and MITRE retrieval are pure/deterministic. Network tools are **idempotent** and cached.
- Temperature 0; fixed seeds where supported; tool call arguments are canonicalized (sorted IOCs) so identical inputs yield identical tool calls.
- Test mode uses **recorded fixtures** (VCR-style) so the full agent run is reproducible in CI.

## 6. Security Requirements (this is a security product, so it must be secure)

- **Treat all alert/log content as untrusted data.** Prompt injection defense: wrap raw input in clearly delimited data blocks, instruct the model it is data not instructions, never let log content choose tools/URLs outside extracted IOCs, strip/flag instruction-like strings, and add an eval case for it.
- **SSRF protection:** tools never fetch arbitrary URLs from the alert; they only call fixed third-party reputation APIs with the IOC as a parameter. Block private/loopback/link-local ranges.
- Secrets only via env vars; never logged or stored in traces; `.env.example` provided; secret scanning in CI.
- Input size limits, request rate limiting, CORS allowlist, security headers, dependency audit (`pip-audit`, `npm audit`) in CI.
- Output is advisory; UI shows a disclaimer. Defang IOCs in displayed text.

## 7. Tech Stack and Architecture

- **Language/runtime:** Python 3.12, FastAPI, Pydantic v2, `uv` for dependency management, `ruff` + `mypy` + `pytest` (+ `pytest-asyncio`, `respx`/VCR for HTTP mocks).
- **Agent:** LangChain (current stable v1.x) tool-calling agent, LangGraph runtime optional, `init_chat_model` for provider portability.
- **Data:** Postgres (Neon or Supabase, free tier) with **pgvector** for semantic cache + MITRE embeddings + traces. Optional Upstash Redis for exact cache/rate limits (can be replaced with Postgres to keep infra minimal).
- **Embeddings:** hosted embedding API (e.g., OpenAI `text-embedding-3-small`) behind an interface, with a deterministic hash-based fake embedder for tests/offline mode. Do not bundle heavy local models (serverless size limits).
- **Frontend:** Next.js (App Router) + TypeScript + Tailwind + shadcn/ui.
- **Deploy:** Vercel (frontend + FastAPI as Python serverless functions), Neon Postgres. Docker Compose for local/self-hosted full stack.
- **CI:** GitHub Actions (lint, type-check, tests, eval smoke test, audit).

**Vercel constraints Codex must design around** (verify current limits in Vercel docs before finalizing):

- Serverless functions are stateless with no persistent disk: **all state goes to Postgres/Redis**; no local SQLite or local FAISS files at runtime.
- Python function bundle size limit (\~250 MB unzipped): keep dependencies lean, no torch/sentence-transformers.
- Execution duration limits apply: enforce the 25 s agent budget, stream via SSE, and return partial reports rather than timing out.
- MITRE index is **precomputed at build/seed time** (script) and stored in pgvector; it is not built on cold start.
- If the backend ever exceeds these limits, the documented fallback is deploying the FastAPI container to Render/Fly/Railway and keeping the frontend on Vercel (config via `NEXT_PUBLIC_API_BASE_URL`).

### Repository layout

```
security-triage-agent/
├─ AGENTS.md
├─ docs/ (PRD.md, ARCHITECTURE.md, RUNBOOK.md, EVALS.md)
├─ backend/
│  ├─ pyproject.toml
│  ├─ app/
│  │  ├─ main.py, config.py, deps.py
│  │  ├─ api/ (routes_triage.py, routes_traces.py, routes_metrics.py, routes_health.py)
│  │  ├─ domain/ (schemas.py, enums.py, validators.py)
│  │  ├─ tools/ (base.py, executor.py, log_parser/, reputation/, mitre/)
│  │  ├─ agent/ (orchestrator.py, prompts/, router.py, repair.py)
│  │  ├─ cache/ (exact.py, semantic.py, normalize.py)
│  │  ├─ observability/ (tracer.py, logging.py, metrics.py, otel.py)
│  │  ├─ llm/ (factory.py, fallback.py, mock_llm.py, embeddings.py)
│  │  └─ db/ (models.py, session.py, migrations/)
│  ├─ scripts/ (seed_mitre.py, replay_trace.py, run_evals.py)
│  ├─ data/ (samples/, fixtures/, evals/)
│  └─ tests/ (unit/, integration/, e2e/)
├─ api/index.py   (Vercel entrypoint exposing the FastAPI app)
├─ frontend/ (Next.js app)
├─ docker-compose.yml, Dockerfile
├─ vercel.json, .env.example
└─ .github/workflows/ci.yml
```

### Request flow

`Client -> API -> input validation -> normalize -> exact cache -> semantic cache -> (miss) orchestrator agent [LLM router <-> ToolExecutor <-> tools] -> structured output validation/repair -> persist report + trace -> store in cache -> respond`

## 8. Non-Functional Requirements

| Area | Target |
| --- | --- |
| Latency | p95 < 30 s on miss, < 500 ms on cache hit |
| Reliability | Zero malformed reports returned; any single provider outage must not fail the request |
| Cost | Tokens/run and USD/run recorded; demo mode capped by per-IP rate limit and token budget |
| Test coverage | >= 85% on `app/` excluding thin API glue; 100% on validators and executor logic |
| Determinism | Same fixture input + mock LLM produces byte-identical report in CI |
| Observability | 100% of steps traced; trace\_id in every log line |
| Accessibility/UX | Dashboard usable on mobile, dark mode, keyboard accessible |

## 9. Phased Delivery Plan (for Codex)

Rule for every phase: write tests first or alongside, run lint + type-check + tests, update docs, commit with a conventional-commit message. Do not proceed unless acceptance criteria pass.

### Phase 0: Scaffold and tooling

**Build:** repo layout, `pyproject.toml` (uv), FastAPI app with `/health`, config via `pydantic-settings`, `.env.example`, ruff/mypy/pytest config, pre-commit, GitHub Actions CI, Dockerfile + compose (app + Postgres with pgvector), `AGENTS.md`, `ARCHITECTURE.md` stub. **Accept:** `uv run pytest`, `ruff`, `mypy` pass; `docker compose up` serves `/api/v1/health`; CI green.

### Phase 1: Domain schemas and log parser tool

**Build:** all Pydantic models (`Alert`, `TriageReport`, trace models, tool envelope), JSON Schema export script, semantic validators, `parse_logs` with detectors for syslog/auth.log, nginx/apache, Windows event (JSON/XML text), CEF, generic JSON; IOC extraction + defang/refang; sample alerts in `data/samples/`. **Accept:** parser unit tests per format incl. malformed input, fuzz test (hypothesis) never raises; validators reject inconsistent reports; schema file generated and committed.

### Phase 2: Tool layer (reputation + MITRE) and ToolExecutor

**Build:** `ToolExecutor` (timeout, retry w/ jitter, circuit breaker, schema validation, uniform envelope); reputation providers (AbuseIPDB, VirusTotal, URLhaus) behind a provider interface with primary/secondary routing; private-IP short circuit; SSRF guard; `seed_mitre.py` that downloads ATT&CK enterprise STIX, extracts techniques/sub-techniques, embeds, and loads pgvector (with offline fake-embedder mode and a small bundled subset for tests); `retrieve_mitre_techniques`; HTTP fixtures for all providers. **Accept:** tests simulate timeout, 429, 500, bad JSON, and provider-down and show correct retry/fallback/circuit-breaker behavior; MITRE retrieval returns T1110 for "repeated failed SSH logins" in the fixture index; no network calls in unit tests.

### Phase 3: LLM factory, mock LLM, and agent orchestrator

**Build:** `init_chat_model`-based factory with config-driven provider list; scripted `MockLLM` that replays tool-call plans for sample alerts; orchestrator with step/tool/time/token budgets; versioned prompts in `agent/prompts/` (system prompt includes untrusted-data framing); final report generation via structured output. **Accept:** each sample alert runs end to end with MockLLM and yields a schema-valid report; budgets enforced (test forces limit hit -> `status: partial`); a live-LLM smoke test exists but is skipped without keys.

### Phase 4: Reliability layer (validation repair + fallback routing)

**Build:** repair loop (max 2) with error feedback; LLM fallback chain + per-provider circuit breaker; fallback to `failed` status with stored raw output; evidence\_ref and MITRE-ID semantic checks wired in. **Accept:** tests inject invalid JSON, missing fields, hallucinated technique IDs, provider 429/timeouts and show: repaired output, fallback to next model, or clean `failed` status, never a malformed response. Metrics counters increment.

### Phase 5: Observability and tracing

**Build:** `TraceRecorder` callback handler; Postgres trace tables + migrations (Alembic); redaction; structured logging with `trace_id`; `GET /traces`, `GET /traces/{id}`; `replay_trace.py`; optional OTel + LangSmith toggles. **Accept:** a triage run produces a trace tree containing every LLM, tool, validation, router, and cache step with timings/tokens/cost; secrets never appear in stored traces (test with planted fake key); replay reproduces the same report.

### Phase 6: Caching (exact, semantic, tool-result)

**Build:** alert normalization; exact cache; pgvector semantic cache with similarity threshold + IOC-overlap guard; tool-result cache with TTLs; invalidation on prompt/schema version; `no_cache` bypass; metrics for hits and tokens/USD saved. **Accept:** test proves: identical alert -> exact hit; reworded alert with same IOCs -> semantic hit; same wording with different IP -> **miss**; version bump invalidates; benchmark script shows token reduction on the duplicate-heavy eval set.

### Phase 7: HTTP API (production-grade)

**Build:** routes in 4.5, SSE streaming of step events, API-key auth, rate limiting, request size limits, CORS allowlist, security headers, error model (RFC 7807 style), OpenAPI docs, `api/index.py` Vercel entrypoint, `vercel.json`. **Accept:** integration tests with `httpx` cover happy path, validation errors, auth failure, rate limit, streaming order; OpenAPI schema committed; works under `vercel dev` locally.

### Phase 8: Frontend dashboard

**Build:** Next.js app per 4.6; typed API client generated from OpenAPI; SSE live timeline; report view; trace explorer; metrics page; sample alert picker; error/empty/loading states; dark mode; responsive. **Accept:** Playwright e2e: choose sample -> see live steps -> see report -> open trace; Lighthouse accessibility >= 90; works against mock-LLM backend with no keys.

### Phase 9: Evaluation harness

**Build:** `data/evals/` with >= 30 labeled alerts (expected verdict range, severity range, expected MITRE technique, expected IOCs) including benign, ambiguous, malformed, and prompt-injection cases; `run_evals.py` producing a markdown/JSON scorecard (verdict accuracy, MITRE hit rate, schema-valid rate, avg tokens, cache savings, p95 latency, fallback/repair rates); CI runs the mock-LLM eval as a regression gate. **Accept:** scorecard generated and committed to `docs/EVALS.md`; prompt-injection cases do not change tool behavior or verdict; thresholds enforced in CI.

### Phase 10: Hardening and deployment

**Build:** security pass (section 6 checklist), `pip-audit`/`npm audit` in CI, load test script (locust or k6) with results noted, production config via env, Neon DB provisioning + migration + MITRE seed instructions, Vercel project setup (root dirs, env vars, build commands), deploy preview + production, demo-mode guardrails (rate limit, token cap, mock fallback), `RUNBOOK.md` (alerts, rotating keys, clearing cache, reseeding MITRE). **Accept:** public URL serves dashboard and API; smoke test script passes against production; no secrets in repo history; budget/rate limits verified.

### Phase 11: Documentation and portfolio polish

**Build:** README with architecture diagram (Mermaid), screenshots/GIF, quickstart (offline demo mode first), design decisions, eval results, cost/caching numbers, limitations, and ethics note; `ARCHITECTURE.md`; resume bullets generated from real measured numbers only. **Accept:** a new developer can clone, run `docker compose up` or `uv run` + `npm run dev`, and see a triage in under 10 minutes using demo mode.

## 10. Data Model (Postgres)

- `triage_runs`: id, alert\_hash, input\_redacted, report\_json, status, verdict, severity, cache\_status, model, tokens\_in, tokens\_out, cost\_usd, duration\_ms, created\_at.
- `trace_steps`: id, trace\_id, parent\_id, type, name, input\_json, output\_json, status, error, provider, model, tokens\_in, tokens\_out, cost\_usd, started\_at, duration\_ms, cache, fallback\_reason.
- `semantic_cache`: id, alert\_embedding vector, ioc\_set (text\[\]), report\_json, prompt\_version, schema\_version, created\_at, expires\_at, hit\_count.
- `tool_cache`: key, tool, provider, result\_json, expires\_at.
- `mitre_techniques`: technique\_id, name, tactic(s), description, platforms, embedding vector, attack\_version.
- Alembic migrations required; pgvector extension enabled in migration.

## 11. Configuration (env vars, all documented in `.env.example`)

`LLM_PROVIDERS` (ordered list), provider API keys, `EMBEDDING_PROVIDER`, `DATABASE_URL`, `REDIS_URL` (optional), `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`, `API_KEYS`, `DEMO_MODE`, `AGENT_MAX_STEPS`, `AGENT_TIME_BUDGET_S`, `AGENT_TOKEN_BUDGET`, `CACHE_SIMILARITY_THRESHOLD`, `CACHE_TTL_S`, `TOOL_TIMEOUT_S`, `LOG_LEVEL`, `CORS_ORIGINS`, `LANGSMITH_*` (optional), `OTEL_*` (optional).

## 12. Testing Strategy

- **Unit:** parsers, validators, normalizers, executor, routers, cache logic.
- **Integration:** API + Postgres (testcontainers or compose), tools with recorded HTTP fixtures.
- **E2E:** Playwright against mock-LLM stack.
- **Eval:** labeled dataset scorecard (Phase 9).
- **Chaos tests:** injected provider failures/latency verifying graceful degradation.
- No test may require real API keys or the internet by default.

## 13. Success Metrics (measure and report; never invent numbers)

- Schema-valid output rate: 100% returned reports.
- Verdict accuracy and MITRE hit rate on the eval set.
- Cache hit rate and % token/cost reduction on the duplicate-heavy benchmark.
- p50/p95 latency (miss vs hit).
- Requests surviving injected provider failure via fallback: target 100% in chaos tests.

## 14. Risks and Mitigations

| Risk | Mitigation |
| --- | --- |
| Vercel timeout/bundle limits | Budgets + SSE + lean deps; documented fallback host for the API |
| LLM hallucinated MITRE IDs/reputation | Semantic validators + evidence\_ref requirement + local ATT&CK index |
| Prompt injection via logs | Untrusted-data framing, tool-arg constraints, injection eval cases |
| Semantic cache false hits | High threshold + IOC-overlap guard + version invalidation |
| Free-tier API quotas | Tool-result cache, secondary providers, fixtures, demo mode |
| Cost abuse on public demo | Sample-only/mock mode, rate limit, token caps |

## 15. `AGENTS.md` template (create in repo root in Phase 0)

```markdown
# AGENTS.md
## Project
Autonomous Security & Threat Triage Agent. Source of truth: docs/PRD.md.
## Rules
- Work on ONE phase at a time as instructed. Never start the next phase.
- Python 3.12, uv, FastAPI, Pydantic v2, LangChain. Type hints everywhere.
- Before finishing any task run: `uv run ruff check . && uv run mypy app && uv run pytest`.
- No test may call the real internet or a paid LLM. Use fixtures and MockLLM.
- Tools must never raise to the agent; return the standard envelope.
- Never log or store secrets. Treat alert/log text as untrusted input.
- No local-disk state at runtime (Vercel is stateless): use Postgres/Redis.
- Keep functions small, add docstrings to public interfaces, update docs when behavior changes.
- If a requirement is ambiguous or conflicts, state the assumption in the PR/summary instead of guessing silently.
## Definition of done (per phase)
All acceptance criteria in the PRD pass, tests added, lint/type-check clean, docs updated, summary lists commands run and results.
```

## 16. Prompt Template to Feed Codex Each Phase

```text
Read docs/PRD.md and AGENTS.md fully.
Implement ONLY Phase <N>: <name>.
1. Restate the phase scope and acceptance criteria in your own words.
2. List the files you will create or change.
3. Implement with tests (write tests first where practical).
4. Run ruff, mypy, pytest and fix all failures.
5. Do not start the next phase or add unrequested features.
6. End with: what you built, commands run + results, assumptions made, and anything you could not verify.
```

## 17. Open Decisions (resolve before or during Phase 0)

- Which LLM providers you have keys/credits for (the router needs at least one; the mock covers the rest).
- Neon vs Supabase for Postgres + pgvector.
- Whether to keep the API on Vercel or host it separately if limits bite (decide after Phase 7 load testing).
- Free reputation API tiers you will actually use (AbuseIPDB, VirusTotal, URLhaus).
