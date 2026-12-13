"""Consistent HTTP problem details without reflecting request contents."""

from collections.abc import Mapping
from http import HTTPStatus
from typing import Any

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from pydantic import Field
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import JSONResponse

from app.domain.schemas import DomainModel

PROBLEM_MEDIA = "application/problem+json"
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    "Cache-Control": "no-store",
}
_VALIDATION_NAMES = {
    "body",
    "query",
    "path",
    "header",
    "raw_text",
    "source",
    "timestamp",
    "format_hint",
    "id",
    "sample_id",
    "stream",
    "no_cache",
    "trace_id",
    "limit",
    "offset",
    "status",
    "verdict",
}


class ProblemIssue(DomainModel):
    """A validation location and machine-readable failure code."""

    loc: list[str | int]
    code: str


class Problem(DomainModel):
    """RFC problem details with an optional list of validation errors."""

    type: str = "about:blank"
    title: str
    status: int
    detail: str
    errors: list[ProblemIssue] = Field(default_factory=list)


def problem(status: int, detail: str, issues: list[ProblemIssue] | None = None) -> Problem:
    """Build a problem using only application-controlled details."""
    return Problem(
        title=HTTPStatus(status).phrase,
        status=status,
        detail=detail,
        errors=issues or [],
    )


def problem_response(
    payload: Problem,
    *,
    headers: Mapping[str, str] | None = None,
) -> JSONResponse:
    """Render problem JSON with the matching HTTP status."""
    return JSONResponse(
        payload.model_dump(mode="json", exclude_defaults=False),
        status_code=payload.status,
        media_type=PROBLEM_MEDIA,
        headers={**SECURITY_HEADERS, **(headers or {})},
    )


def problem_responses(*statuses: int) -> dict[int | str, dict[str, Any]]:
    """Document a route's problem response media types."""
    return {
        code: {
            "description": HTTPStatus(code).phrase,
            "content": {PROBLEM_MEDIA: {"schema": {"$ref": "#/components/schemas/Problem"}}},
        }
        for code in statuses
    }


def install_problems(app: FastAPI, *extra_models: type[DomainModel]) -> None:
    """Install sanitized exception handling and schema definitions."""

    @app.exception_handler(RequestValidationError)
    async def invalid(_request: Request, error: RequestValidationError) -> JSONResponse:
        issues = [
            ProblemIssue(
                loc=[
                    part if isinstance(part, int) or part in _VALIDATION_NAMES else "field"
                    for part in issue["loc"]
                ],
                code=issue["type"],
            )
            for issue in error.errors()[:20]
        ]
        return problem_response(problem(422, "Request validation failed.", issues))

    @app.exception_handler(HTTPException)
    async def http_error(_request: Request, error: HTTPException) -> JSONResponse:
        detail = error.detail if isinstance(error.detail, str) else "The request failed."
        return problem_response(problem(error.status_code, detail), headers=error.headers)

    @app.exception_handler(Exception)
    async def unexpected(_request: Request, _error: Exception) -> JSONResponse:
        return problem_response(problem(500, "The request could not be completed."))

    generate = app.openapi

    def openapi() -> dict[str, Any]:
        schema = generate()
        models = schema.setdefault("components", {}).setdefault("schemas", {})
        schema_models: tuple[type[DomainModel], ...] = (Problem, *extra_models)
        for schema_model in schema_models:
            model = schema_model.model_json_schema(ref_template="#/components/schemas/{model}")
            models.update(model.pop("$defs", {}))
            models[schema_model.__name__] = model
        return schema

    app.openapi = openapi  # type: ignore[method-assign]
