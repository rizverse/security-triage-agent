# Architecture

## Phase 0

`backend/app/main.py` is the FastAPI entry point. `GET /api/v1/health` and its
`/health` alias report process liveness with HTTP 200 and `{"status":"ok"}`.
Postgres is a separate Compose service that enables pgvector when its volume
is first initialized.
The liveness endpoint has no database dependency.

Pydantic Settings reads `ASTTA_APP_NAME` from the environment or the repository
root `.env`, with the environment taking precedence. The `POSTGRES_*` variables
configure the development database in Compose. `.env.example` provides local
defaults, and Compose can start without a `.env` file.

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
