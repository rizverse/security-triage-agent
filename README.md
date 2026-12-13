# Autonomous Security & Threat Triage Agent

Triage a security alert with the offline mock model or configured providers,
and inspect the report and its step trace. The API serves seven synthetic
alerts at `GET /api/v1/samples`. [Architecture](docs/ARCHITECTURE.md)

## Running without Docker

Install Python 3.12 and uv. The default mock uses bundled fixtures, and traces
stay in memory when no database URL is configured.

From the repository root:

```console
cd backend
uv sync --locked
uv run uvicorn app.main:app --reload
```

For Neon or another PostgreSQL database with pgvector, put the direct URL in
`DATABASE_URL_DIRECT` and the pooled URL in `DATABASE_URL` in the ignored
`backend/.env`. Use the direct URL for migrations and local database work,
and the pooled URL for the deployed app. To run the app locally over a direct
connection, set its `DATABASE_URL` to the direct URL as well. Keep provider
options such as Neon's `sslmode=require` and never commit connection URLs.
Process environment variables take precedence over `backend/.env`, which
takes precedence over the repository root `.env`.

```console
uv run python -m scripts.check_db
uv run alembic upgrade head
uv run pytest
```

The PostgreSQL tests opt in through the process variable `DATABASE_URL`.
The trace storage test creates and drops a unique schema per invocation.

## Dashboard and offline demo

Install Node.js 22.19 or later in addition to Python and uv. In one PowerShell
terminal, start the backend with mock tools and the demo route enabled:

```powershell
Set-Location backend
uv sync --locked
$env:DATABASE_URL = ''
$env:DATABASE_URL_DIRECT = ''
$env:LLM_PROVIDERS = 'mock'
$env:EMBEDDING_PROVIDER = 'fake'
$env:DEMO_MODE = 'true'
uv run uvicorn app.main:app --host 127.0.0.1 --port 8000
```

In a second terminal, from the repository root:

```console
cd frontend
npm ci
npm run dev
```

Open http://localhost:3000, select a bundled sample, and run triage. The
report links to the trace captured in that tab. No provider or API key is
needed for the sample workflow. Set `ASTTA_API_URL` on the Next.js server if
the backend listens elsewhere.

For custom alerts, stored traces, and metrics, configure a backend key in
`API_KEYS` and set `DASHBOARD_API_KEY` to that key on the Next.js server.
Set a separate strong `DASHBOARD_PASSWORD` on the Next.js server and enter
only that password through the dashboard's Operator control. Serve the
dashboard over HTTPS when it is accessed off loopback.

To regenerate the client, export OpenAPI with
`uv run python -m scripts.export_openapi` from `backend/`, then run
`npm run generate:api` from `frontend/`. Commit both artifacts together.

From `frontend/`, run `npm run lint`, `npm run typecheck`, `npm test`, and
`npm run build`. Run `npx playwright install chromium` once, then
`npm run test:e2e` for the browser flows and Lighthouse accessibility check.
`BROWSER_EXECUTABLE` can point to an existing Chromium or Chrome executable.
