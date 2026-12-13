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
