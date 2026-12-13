# Autonomous Security & Threat Triage Agent

Turn a security alert into a validated report with a verdict, severity, indicators, MITRE ATT&CK mappings, and next steps. Follow the streamed execution and open the evidence trace from the report.

[Try the public demo](https://astta-dashboard.vercel.app) · [Architecture](docs/ARCHITECTURE.md) · [Evaluation](docs/EVALS.md) · [Runbook](docs/RUNBOOK.md) · [Portfolio](docs/PORTFOLIO.md)

## Offline demo quickstart

Install Git, Python 3.12, uv, and Node.js 22.19+ with npm. You need repository access and internet for the clone and first dependency install. Triage itself uses the mock model, bundled ATT&CK data, and in-memory stores without a database or provider keys.

From a new PowerShell terminal:

```powershell
git clone https://github.com/rizverse/security-triage-agent.git
Set-Location security-triage-agent/backend
$env:LLM_PROVIDERS = 'mock'
$env:EMBEDDING_PROVIDER = 'fake'
$env:DEMO_MODE = 'true'
$env:DATABASE_URL = ''
$env:DATABASE_URL_DIRECT = ''
uv sync --locked
uv run --locked uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, from the checkout root:

```powershell
Set-Location frontend
$env:ASTTA_API_URL = 'http://127.0.0.1:8000'
npm ci
npm run dev -- --hostname 127.0.0.1
```

Open [the local dashboard](http://127.0.0.1:3000). Choose **SSH brute force**, select **Run triage**, then choose **Open trace** on the report. The demo trace stays in the current tab until reload. On macOS or Linux, use `cd` in place of `Set-Location` and `export NAME=value` for the environment settings.

The Windows verification took **1 min 18 s** from starting the clone through opening the first report and trace. It included fresh dependency downloads and excluded prerequisite installation and GitHub sign-in. The backend and frontend setup ran in parallel. [Measurement details](docs/PORTFOLIO.md#quickstart-verification)

## See a triage run

![Bundled phishing sample selected, live timeline receiving steps, completed report, then the demo trace](docs/media/demo-triage.gif)

[Report screenshot](docs/media/demo-report.png) · [Trace screenshot](docs/media/demo-trace.png)

## Architecture

```mermaid
flowchart LR
    Browser[Browser] --> Dashboard[Next.js server relay]
    Dashboard --> API[FastAPI auth and limits]
    API --> Check[Sanitize and normalize]
    Check --> Cache[Exact and guarded semantic cache]
    Cache -->|Miss or bypass| Agent[Budgeted LangChain orchestrator]
    Agent --> Tools[Parser, passive reputation, ATT&CK]
    Agent --> Validate[Schema and evidence validation]
    Validate -->|Repair or fallback| Agent
    Validate -->|Report| Stream[SSE steps and report]
    Cache -->|Hit| Stream
    Stream --> Dashboard
    API --- Data[(Postgres with pgvector for operator data)]
    Cache --- Data
```

- The server relay keeps operator API keys server-side. Public demo traffic accepts bundled samples and uses the offline mock under rate and token limits.
- The orchestrator treats log text as untrusted data, restricts tool inputs to extracted indicators, and checks evidence references and ATT&CK IDs before returning a report.
- Cache keys include version and model identity. Semantic hits require matching protected indicators such as IPs, URLs, and hashes, even when alert wording is similar.
- Configured operator runs persist redacted traces in PostgreSQL. The public trace view uses a separate snapshot of the demo steps received by the current tab.

## Measured results

| Measurement | Result |
| --- | --- |
| Offline evaluation | 68/68 valid reports, 34/34 correct verdicts, 20/20 positive ATT&CK cases matched, and 4/4 injection pairs preserved verdict and tool behavior |
| Warm repeats on the evaluation set | 30/34 exact hits and 16,022 fewer mock tokens, an 87.78% reduction from the cold pass |
| Mixed cache benchmark | 11/19 hits, including 2 semantic hits. Usage fell from 10,469 to 4,308 tokens, with zero false hits in the workload |
| Cost | Actual mock cost was $0. The mixed benchmark's estimated savings were $0.010886 at illustrative rates of $1 input and $4 output per million tokens |
| Local k6 load test | 24 requests, four concurrent users, zero errors. Cache-hit p95 was 498 ms and cache-miss p95 was 3,033 ms |

The evaluation uses synthetic alerts and deterministic offline behavior. Production verification covered the demo smoke flow and protection of private endpoints. [Scorecard](docs/EVALS.md) · [Benchmark details](docs/PORTFOLIO.md#measured-results) · [Production verification](docs/RUNBOOK.md#first-verified-release)

## Limitations and responsible use

Mock verdicts measure regression against labeled fixtures. Live-provider accuracy and costs depend on the alerts and configured models. Reputation can be unavailable without configured provider credentials, and metrics are scoped to the current API process. Similarity cache results depend on the workload and embedding configuration.

Use the tool on alerts you are authorized to handle. Submit synthetic data to the public demo and remove secrets and personal data before sharing logs. The tool performs passive reputation lookups and recommends actions for human review. Review the underlying evidence before acting on any report.

## Developer setup

For custom alerts, stored traces, or metrics, set the backend `API_KEYS` and configure `DASHBOARD_API_KEY` and a separate `DASHBOARD_PASSWORD` on the Next.js server. Enter the dashboard password through **Operator**. Use HTTPS off loopback.

For PostgreSQL, set `DATABASE_URL` to the runtime connection and `DATABASE_URL_DIRECT` to the direct migration connection in the ignored backend environment file. From `backend/`, run `uv run --locked alembic upgrade head`. See the [runbook](docs/RUNBOOK.md#database-migration-and-attck-seed) for pgvector checks and ATT&CK seeding. PostgreSQL tests opt in through the `DATABASE_URL` process variable. The repository's Docker Compose file starts the API and pgvector database. Use the npm commands above for the dashboard.

To regenerate API types, run `uv run --locked python -m scripts.export_openapi` from `backend/` and `npm run generate:api` from `frontend/`. Commit the schema and generated types together.

Run `uv sync --locked --extra otel`, `uv run --locked ruff check .`, `uv run --locked mypy app`, and `uv run --locked pytest` from `backend/`. Run `npm run lint`, `npm run typecheck`, `npm test`, and `npm run build` from `frontend/`. Install Chromium with `npx playwright install chromium` before running `npm run test:e2e`, or point `BROWSER_EXECUTABLE` at an existing Chromium-compatible browser.
