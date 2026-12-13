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
