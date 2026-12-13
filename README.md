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
