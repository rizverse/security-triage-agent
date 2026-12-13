# Autonomous Security & Threat Triage Agent

Phase 1 provides alert and triage-report schemas, an offline log parser, and
sample alerts at `GET /api/v1/samples`. See [Architecture](docs/ARCHITECTURE.md)
for the parser design and Docker Compose instructions.

## Running without Docker

Install Python 3.12 and uv. To configure Postgres, copy `.env.example` to `.env` in
the repository root and set `DATABASE_URL` to the connection string for a Neon
database or another Postgres database with pgvector enabled. Use the provider's
connection options, such as `sslmode=require` for Neon, and keep the URL in `.env`.

From the repository root:

```console
cd backend
uv sync --locked
uv run uvicorn app.main:app --reload
```

The backend reads `DATABASE_URL` from the process environment or the root
`.env`. In Phase 1, the API and parser can run without a database. The
Postgres integration test uses `DATABASE_URL` to check for the installed
`vector` extension and skips when the URL is unset.

```console
uv run pytest
```
