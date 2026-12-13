# Architecture

## Shipped system

The dashboard and API run as separate Vercel projects. The Next.js App Router
relays same-origin requests through a server-only allowlist. FastAPI accepts
bundled demo sample IDs publicly and requires `X-API-Key` for operator alerts,
stored traces, and metrics. Health checks report process liveness. Readiness
checks the rate-limit dependency in database-backed environments.

| Mode | Execution | State |
| --- | --- | --- |
| Local offline demo | MockLLM, fake embeddings, bundled ATT&CK index | In-memory rate limits, caches, and traces |
| Deployed public demo | The same sample-only mock workflow with shared request and token limits | Postgres rate limits and an in-memory demo agent. The dashboard retains a safe session trace in the current tab. |
| Configured operator mode | MockLLM or an ordered chain of configured providers. Custom alerts are accepted after authentication. | Redacted traces and report and tool caches use PostgreSQL when configured. Metrics are process-local. |

The API sanitizes and normalizes input before consulting the report cache. A
miss starts a budgeted tool-calling loop. The report goes through schema and
semantic validation, with bounded repair and provider fallback. The live SSE
stream carries redacted steps and the final report. A cache hit creates a new
trace with a link to the source evidence.

API functions run in Singapore near the Neon database. Preview and
Production use separate Neon branches. Production runtime connects through
Neon's pooler. Alembic migrations and offline ATT&CK seeding use the direct
connection. Compose provides a local FastAPI service and a separate pgvector
service. The Compose app's default configuration has no database connection.
Use the README quickstart when you only need the hosted or local demo.

[Quickstart](../README.md#offline-demo-quickstart) · [Offline evaluation](EVALS.md) · [Deployment and rollback](RUNBOOK.md)

## Run locally

From `backend/` with uv and Python 3.12 available:

```console
uv sync --locked
uv run uvicorn app.main:app
```

From the repository root in PowerShell with Docker Desktop running Linux containers:

```powershell
docker compose up --build --wait
curl.exe --fail http://localhost:8000/api/v1/health
Get-Content -Raw scripts/check-pgvector.sql | docker compose exec -T db sh -ec 'exec psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
docker compose down
```

The SQL check prints the installed extensions, including `vector`, and fails if
that extension is missing. If the database volume was created before the init
script was added, run the idempotent init SQL against the running database before
the check above:

```powershell
Get-Content -Raw docker/postgres/init/01-pgvector.sql | docker compose exec -T db sh -ec 'exec psql -X -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
```

## Development checks

Run these from `backend/`:

```console
uv run ruff check .
uv run mypy app
uv run pytest
```

In a Git checkout, run `uv run pre-commit install` from `backend/` to enable
the Ruff and mypy hooks. GitHub Actions runs the three development checks and
smoke tests the Compose endpoint and automatic pgvector initialization.

## Phase 1 domain and log parser

`backend/app/domain/` defines the Pydantic contracts for `Alert`,
`TriageReport`, trace steps, and tool results. Alerts must contain non-blank
text of at most 20 KiB in UTF-8. Report validation combines Pydantic field
constraints with `validate_report`, which checks the verdict and severity,
trace evidence references, optional ATT&CK membership, and action ordering.
From `backend/`, run `uv run python -m scripts.export_schema` to update the
committed Alert and TriageReport schemas. Pytest checks them against the models.

`parse_log_text` processes a bounded UTF-8 prefix and notes truncation. It
detects each record's format unless a hint is supplied, groups multiline
Windows records, and keeps unrecognized records as raw events. It preserves
timestamps as logged when the source lacks a year or timezone. It collects
indicators locally, deduplicates and sorts them by type and canonical value,
and separates non-public IPs into `internal`. Classification includes
documentation ranges and multicast addresses. Indicators include a refanged
value and a display form. The LangChain `parse_logs` tool uses a Pydantic input
schema and serializes the `ParseLogsResult` envelope as JSON. Successful tool
calls also carry the typed envelope as a LangChain artifact. The local
latency field is zero to keep identical results byte-for-byte deterministic.

These operations treat log content as data. They make no network calls and
persist no results. `GET /api/v1/samples` serves the seven bundled,
schema-validated synthetic alerts in filename order.

## Phase 2 tool execution

Async tools validate input and output in a shared `ToolExecutor`. Each attempt
has a deadline that includes waiting for a concurrency slot. Retries release
the slot before exponential backoff and jitter. Timeouts, connection failures,
HTTP 429, and HTTP 5xx can be retried. An individual provider's breaker counts
failed calls after retries and admits one recovery probe after cooldown.
Caller cancellation propagates so surrounding request deadlines still work.
The synchronous parser entry point retains its bounded local behavior and
uses the executor's schema validation. Async parser calls use the deadline and
concurrency limits.

```mermaid
flowchart LR
    Request[Tool invocation] --> Input[Pydantic input validation]
    Input --> Route{Tool selection}
    Route -->|Log parse| Execute[ToolExecutor]
    Route -->|Reputation| Guard[Canonicalize and check IOC]
    Guard -->|Local result| Envelope[Validated result envelope]
    Guard -->|Public target| Providers[Primary then secondary]
    Providers -->|Each provider attempt| Execute
    Route -->|ATT&CK| Execute
    Execute --> Limits[Deadline, concurrency, retry and breaker]
    Limits --> Operation[Parser, provider API, or ATT&CK index]
    Operation --> Envelope
```

IP lookups try AbuseIPDB then VirusTotal. URL and domain lookups try VirusTotal
then URLhaus. Missing keys skip the corresponding provider. The guard refangs
and checks IOC syntax locally, then sends the IOC only to fixed API endpoints.
VirusTotal only reads existing reports. Providers cannot redirect the client
to another host. Non-public IPs return `internal` from the IP tool. The URL tool
rejects internal targets, userinfo, and alternate numeric IP forms without
resolving or fetching the target. Successful fallback results carry the prior
failure reason. If every provider fails, the envelope contains the code
`unavailable` and the result explains which providers failed or were skipped.
An absent URLhaus listing is treated as unknown, since URLhaus is a blocklist.

Provider endpoints and authentication follow the
[AbuseIPDB API](https://docs.abuseipdb.com/),
[VirusTotal API](https://docs.virustotal.com/reference/overview), and
[URLhaus API](https://urlhaus.abuse.ch/api).

### MITRE ATT&CK index

Without `DATABASE_URL`, retrieval uses a read-only JSON catalog of 40 synthetic
summaries for ATT&CK techniques and their deterministic hash embeddings.
With `DATABASE_URL`, the index uses exact pgvector cosine search, scoped to
`MITRE_VERSION` and the embedding model used at seed time. Hosted embeddings
use the configured OpenAI model with 1,536 dimensions when a key is set and
`EMBEDDING_PROVIDER` permits it. `allowed_technique_ids()` reads the same index
used by retrieval. Versioned STIX data comes from the
[ATT&CK Enterprise collection](https://github.com/mitre-attack/attack-stix-data/blob/master/index.md).

Set `DATABASE_URL` and run the migration before seeding. Run both commands from `backend/`.

```console
uv run alembic upgrade head
uv run python -m scripts.seed_mitre
```

Set `EMBEDDING_PROVIDER=fake` and use `uv run python -m scripts.seed_mitre --offline`
to load the bundled subset without provider calls. That subset is pinned to
ATT&CK 18.1. With no database configured, pass `--output catalog.json` to export
metadata for the JSON index. Pass `--stix-file` to import a local STIX bundle.
The pgvector pytest test uses the fixture seed and skips when `DATABASE_URL`
is unset. CI applies the migration, seeds the fixture, and tests queries
against a disposable PostgreSQL service.

## Phase 3 triage loop

The Phase 3 implementation was inspected against LangChain 1.6.0, LangChain
Core 1.9.4, and LangGraph 1.3.3. The factory uses `init_chat_model` with
temperature zero, a configured timeout, and no SDK retries. The loop calls
`BaseChatModel.bind_tools(...).ainvoke(...)`, consumes `AIMessage.tool_calls`, and
adds `ToolMessage` responses. Final synthesis calls
`with_structured_output(TriageReport, include_raw=True)` so the raw message is
available for token accounting. LangGraph is a transitive dependency. The
explicit LangChain loop owns run budgets and tool authorization.
[LangChain model interfaces](https://docs.langchain.com/oss/python/langchain/models)

```mermaid
sequenceDiagram
    participant CLI
    participant Agent as Orchestrator
    participant Model as Selected chat model
    participant Tools as Phase 2 tools and executor
    participant Trace as In-memory step recorder
    CLI->>Agent: Validated Alert
    Agent->>Model: Versioned prompt and delimited alert data
    Model-->>Agent: parse_logs tool call
    Agent->>Tools: Parse the original alert
    Tools-->>Agent: Normalized records and IOCs
    Agent->>Trace: Record parser step ID
    Agent->>Model: Delimited result with evidence ID
    Model-->>Agent: Reputation or ATT&CK tool calls
    Agent->>Agent: Authorize, canonicalize, deduplicate, and check budgets
    Agent->>Tools: Execute each approved unique call
    Tools-->>Agent: Validated results
    Agent->>Trace: Record tool steps
    Agent->>Model: Tool results, then one structured synthesis request
    Model-->>Agent: Report and token usage
    Agent->>Trace: Record each model call
    Agent->>Agent: Validate schema, step IDs, and matching tool evidence
    Agent-->>CLI: Report and in-memory trace
```

`LLM_PROVIDERS` orders model candidates. OpenAI, Anthropic, Google GenAI, and
`mock` are supported. Missing credentials skip a candidate during construction.
The first available candidate handles the entire run. If the candidate list
is empty, it defaults to the deterministic mock. The mock uses the same model
interface and tool loop with offline tool settings.

The default budgets are eight model calls including synthesis, 15 unique tool
executions, 25 elapsed seconds, and 12,000 reported tokens. The monotonic
deadline wraps model and tool awaits. Token budgets are checked between calls
using provider usage, with a partial result if usage cannot be checked. A
budget stop returns validated observations already gathered. Invalid final
output returns a failed report with sanitized validation details.

Alert and tool results are JSON-escaped inside distinct data blocks. A run
records instruction flags and safe step metadata in memory. The tool guard
permits only the existing triage tools and checks reputation targets against
canonical parser output. The guard returns the original outcome for repeated
identical calls. The report validators check that typed IOC and ATT&CK claims
are supported by their cited successful tool results. Automatic capture of
the raw LangChain inputs and outputs is disabled for this loop.

Configure `LLM_PRICE_TABLE` as a JSON object keyed by `provider:model`, with
`input` and `output` rates in USD per million tokens. Demo costs are zero.
Live costs are estimates and require a configured rate. Report trace IDs and
durations vary across runs. The mock report's other fields and usage are
deterministic for the same alert and settings.

Run either CLI command from `backend/`.

```console
uv run python -m scripts.run_triage --sample ssh-brute-force
uv run python -m scripts.run_triage --file alert.log --json
```

Regular tests use offline models. The live smoke test requires
`RUN_LIVE_LLM_TESTS=1`, a configured live model, and its API key.

## Phase 4 report repair and model fallback

The repair loop validates the native Pydantic response, the Phase 1 semantic
rules, and the cited tool evidence. If validation fails, it gives the model
the rejected output and specific field or evidence errors in a delimited data
block. Repairs can cite only successful tool steps already gathered for the
run. The model gets up to two repair calls, configurable from zero to two.
Each repair records its feedback and outcome under the repair model call.

```mermaid
flowchart TD
    Select[Admit the next eligible model] --> Generate[Generate structured report]
    Generate -->|Model responds| Validate[Validate schema and evidence]
    Validate -->|Valid| Complete[Return complete report]
    Validate -->|Invalid| Remaining{Repair attempt available?}
    Remaining -->|Yes| Repair[Send validation errors and previous output]
    Repair --> Generate
    Remaining -->|No| Fallback{Another eligible model?}
    Generate -->|Provider failure eligible for fallback| Fallback
    Fallback -->|Yes| Select
    Fallback -->|No| Failed[Return failed report and redacted diagnostics]
    Generate -->|Run budget exhausted| Partial[Return partial report with gathered evidence]
```

Candidates are considered in configured order, with explicit mock candidates
last. The factory uses an offline mock when no live or explicitly configured
candidate is available. Eligible failures include timeouts, connection
errors, HTTP 429, HTTP 5xx, HTTP 401/403, and repair exhaustion. Unknown model
errors are logged by exception type and may fall back. Programmer errors
propagate to the caller. Other fatal provider responses end the run.

Tool outcomes are kept in one run and passed to synthesis in a provider-neutral
evidence block. A candidate that takes over after tool execution synthesizes
from that block. A candidate that takes over before any tool result can start
planning. The wall-clock, model-step, and token budgets are shared across
repairs and fallbacks. Report metadata identifies the final candidate and
whether routing switched models. Reports produced by the mock carry an
offline-mock limitation.

The LLM router and ToolExecutor use the same circuit breaker implementation
with independently configured circuits. The LLM breaker counts terminal
candidate failures and allows one probe per provider after its cooldown.
Router steps record skipped providers and the reason for each actual switch.
On terminal failure, the run result carries the last rejected output preview
with credential patterns and configured secrets redacted before the 4,096
character limit is applied.

The metrics registry exposes process-level snapshots of validation failures,
repair attempts and successes, model fallbacks, circuit openings, failed and
partial runs, and terminal candidate errors by provider and code. Enable
metrics in the CLI with this command from `backend/`.

```console
uv run python -m scripts.run_triage --sample ssh-brute-force --json --metrics
```

## Phase 5 tracing and storage

The orchestrator assigns a UUID4 and traces sanitizer, chat, tool, validation,
repair, and routing steps. A LangChain callback captures message and tool
events. The recorder combines those events with the orchestrator's semantic
status, timing, usage, price estimates, and evidence IDs. A tool step belongs
to the planning call that requested it. Validation and repair records sit
under the corresponding synthesis or repair LLM call. A model transition
belongs to the last call made by its source candidate. A circuit skip can
appear at the root when that candidate made no call during the run.

```text
s1 sanitizer sanitize_alert
s2 llm       plan
└─ s3 tool    parse_logs
s4 llm       plan
└─ s5 tool    retrieve_mitre_techniques
s6 llm       plan
s7 llm       synthesize
└─ s8 validation validate (invalid_report)
s9 llm       repair
├─ s10 validation validate (invalid_report)
├─ s11 repair     repair_report (invalid_report)
└─ s12 router     fallback (repair_exhausted)
s13 llm      synthesize
└─ s14 validation validate (success)
```

Payloads are recursively redacted before truncation. Stored reports preserve
their schema and use the same redaction rules. Trace JSON logs carry
`trace_id` and `step_id` and include operation metadata only. A run summary
records the terminal status, elapsed time, and total usage and cost. Metrics
count persistence failures and steps by type. With `DATABASE_URL` configured,
SQLAlchemy writes `triage_runs` and `trace_steps` in one transaction for each
terminal run. A write error emits a correlated error and leaves the report
available to the caller. The runtime uses asyncpg, `NullPool`, TLS settings
translated from the URL, and disabled driver and dialect statement caches.
Without a database URL, trace reads and writes use process memory.

The Phase 5 API includes `POST /api/v1/triage`, which returns a validated
report with `meta.trace_id`. `GET /api/v1/traces` accepts `limit`, `offset`,
`status`, and `verdict`, and returns newest entries first. Follow
`next_offset` until it is null. `GET /api/v1/traces/{trace_id}` returns the
report and recursively nested steps. An unknown UUID returns 404.

Export or replay from `backend/`. Replay feeds captured LangChain messages
and tool envelopes into the orchestrator offline. It checks every report field
except the new run's UUID and elapsed duration. The original hash preserves the
generated alert ID for submissions without an explicit ID. Missing, truncated,
or materially redacted replay data can prevent exact reproduction. Historical
wall-clock interruptions and provider circuit state can also prevent an exact
match. The replay command exits nonzero when it cannot verify the report.

```console
uv run python -m scripts.replay_trace TRACE_UUID --export > trace.json
uv run python -m scripts.replay_trace --file trace.json
```

OpenTelemetry is opt-in with `uv sync --extra otel` and
`TRACE_OTEL_ENABLED=true`. It emits one span per step with the logical parent,
timing, and triage IDs. Configure the collector and service name with the
standard `OTEL_*` environment variables.
[OpenTelemetry OTLP settings](https://opentelemetry.io/docs/languages/sdk-configuration/otlp-exporter/)

For optional LangSmith run summaries, set `LANGSMITH_TRACING=true`,
`LANGSMITH_API_KEY`, and the optional project, endpoint, and workspace
variables in the process environment. The export contains the run status
and aggregate metadata. The local database holds the redacted step payloads.
[LangSmith tracing configuration](https://reference.langchain.com/python/langsmith)

## Phase 6 triage and tool caches

The cache runs after alert sanitization. It collapses whitespace, refangs
indicators, and removes volatile timestamps, request and session IDs, UUIDs,
PIDs, sequence fields, and high source ports. Exact keys hash the normalized
input and all version fields. The namespace includes prompt and schema versions,
the model chain and demo mode, and the embedding model and dimensions. Mock
reports and live reports have separate namespaces.

```mermaid
flowchart TD
    Alert[Sanitize alert] --> Policy{Bypass requested or cache directive flagged?}
    Policy -->|Yes| Agent[Run the agent]
    Policy -->|No| Exact[Normalize and check versioned exact cache]
    Exact -->|Hit| Reply[New trace linked to cached source]
    Exact -->|Miss| Embed[Embed redacted normalized text]
    Embed --> Guard[Filter by version, expiry and identical protected IOCs]
    Guard --> Cosine{Nearest passes cosine and overlap?}
    Cosine -->|Yes| Reply
    Cosine -->|No| Agent
    Embed -->|Cache error| Agent
    Agent --> Done{Complete validated report and source trace saved?}
    Done -->|Yes and caching enabled| Write[Store redacted report with TTL]
```

Network indicators and hashes must match exactly, including internal and
documentation IPs. The overlap setting applies to contextual user and process
indicators and defaults to exact agreement. Lowering it never permits a
different IP, domain, URL, or hash. Both stores use digests for IOC matching.
The database contains redacted report or tool JSON, indicator digests, and
embeddings of redacted normalized text. Report hits record a new trace and link
to the original via `cached_from`. Evidence references resolve against the
source trace. For replay, use that source trace.

Postgres uses the existing runtime pooled connection for both caches and Alembic
uses the direct connection when configured. The report cache uses one table with
an exact-key primary key and an HNSW cosine index for the dimension configured
at migration time. HNSW can be built on an empty table. Dimension changes start
a separate namespace and can use exact search until an index for the new
dimension is created. [pgvector HNSW documentation](https://github.com/pgvector/pgvector#hnsw)

Tool cache entries are keyed by canonical arguments, provider availability
and ordering, and the version namespace. Only successful non-degraded results
are eligible. Explicit bypass disables report and tool reads and writes.
Expired rows are ineligible for serving. The CLI shows cache errors, hits,
misses, bypasses, and saved usage with `--metrics`.

```console
uv run python -m scripts.run_triage --sample ssh-brute-force --json --metrics
uv run python -m scripts.run_triage --sample ssh-brute-force --no-cache
uv run python -m scripts.bench_cache
```

The CLI, database scripts, and pytest initialize the Windows selector loop
through the same helper. Linux keeps its existing policy.

## Phase 7 HTTP API

Set `API_KEYS` to a comma-separated list of secret keys in the backend
environment. Clients send one key in `X-API-Key` for triage, traces, and metrics.
The samples, health, and readiness endpoints are public. Set `DEMO_MODE=true`
to enable `POST /api/v1/demo/triage` with a JSON body such as
`{"sample_id":"ssh-brute-force"}`. Demo requests use the offline mock, accept
only bundled sample IDs, and enforce their own per-client and shared request
limits plus a demo token budget.

Authenticated requests share a fixed-window quota per key. The limiter stores
key digests and uses atomic counters in Postgres when `DATABASE_URL` is
configured. Local development without a database uses per-process counters.
Run migrations before serving traffic with Postgres. Readiness checks access
to the rate-limit table. Configure `CORS_ORIGINS` as a JSON array of exact
origins, such as `["http://localhost:3000"]`. The API accepts JSON bodies up to
`API_MAX_BODY_BYTES` on the triage routes and returns problem details with
`application/problem+json` on errors. A 429 includes `Retry-After`.

Add `?stream=true` to either triage route for SSE. The server sends ordered
`step` events with redacted step metadata, followed by one `report` event
containing the JSON report or an `error` event if execution raises after
streaming starts. Validation, auth, and rate-limit errors still return regular
HTTP problem responses before the stream starts.

```sh
curl --no-buffer -H "X-API-Key: $ASTTA_API_KEY" -H "Content-Type: application/json" \
  --data '{"raw_text":"test alert"}' 'http://localhost:8000/api/v1/triage?stream=true'
```

`GET /api/v1/metrics/summary` reports cache hit rate, tokens saved, average
latency, fallback rate, and validation repair rate. Metrics reflect traffic
handled by the current process.

The OpenAPI document is served at `/openapi.json`. The checked-in copy is
regenerated with `uv run python -m scripts.export_openapi` from `backend/`.
Local Vercel development starts from the repository root with `vercel dev`
and requires an authenticated Vercel CLI. The `api/index.py` entrypoint uses
the same FastAPI app. Regenerate root runtime dependencies after backend lock
changes with `uv export --locked --no-dev --no-hashes --no-emit-project
--no-header --output-file ../requirements.txt` from `backend/`. The Vercel
function config sets a 60-second invocation limit. Keep the sum of model,
agent, and dependent service time within that limit.
[Vercel FastAPI support](https://vercel.com/docs/frameworks/backend/fastapi)

## Phase 8 dashboard

The Next.js App Router serves the triage, traces, and metrics pages. A
same-origin route handler relays only the explicitly supported API methods
and paths. The generated OpenAPI client supplies request and response types.
POST triage consumes SSE with a streaming fetch reader so steps remain visible
if the connection closes before a report arrives.

The relay uses public sample endpoints for demo users. The UI keeps up to
20 demo reports and their safe streamed step metadata in the current tab's
memory. Opening a demo trace reads that session snapshot. It never queries
the protected trace store. Full stored traces and metrics require separate
operator authentication. The relay verifies the dashboard password and sends
the backend key only to its configured upstream. The operator password stays
in browser memory until sign-out or reload. Anonymous demo requests through
the relay share the backend's quota for its peer address.

Latency percentiles use the most recent 512 completed runs in the current API
process and use nearest-rank p50 and p95. Cache and reliability counters are
cumulative for the process. The UI shows an empty latency value before the
first measured run.


## Verification scope

The offline evaluation exercises synthetic alerts and bounded prompt-injection
pairs with deterministic fixtures. The cache benchmark measures token usage
and false hits on a separate mixed workload. Local load measurements cover
cache hits, misses, and the demo quota. Production verification is a bounded
smoke test of health, readiness, the sample-to-trace flow, and operator route
protection. See the [portfolio evidence](PORTFOLIO.md) for measured results and
reproduction commands.
