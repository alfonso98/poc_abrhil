"""The published API contract (story 04). `docs/openapi.json` is generated from this and checked by a test.

FastAPI adds its own 422 "HTTPValidationError" to every operation. We answer validation errors with our single
error shape (400 VALIDATION_ERROR), so that default is removed and every operation lists the error codes it can
return, grouped by HTTP status, straight from the error catalogue.
"""

import json
from typing import Any

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi
from pydantic import BaseModel, Field

from app.domain.errors import ERRORS


class ErrorBody(BaseModel):
    code: str = Field(description="Stable code. See docs/error-catalogue.md.")
    message: str = Field(description="Message for the end user, in Spanish.")


class ErrorResponse(BaseModel):
    error: ErrorBody


def error_responses(*codes: str) -> dict[int | str, dict[str, Any]]:
    """`responses=` for a route: one entry per HTTP status, listing the codes that can come with it."""
    by_status: dict[int, list[str]] = {}
    for code in (*codes, "VALIDATION_ERROR", "INTERNAL_ERROR"):
        by_status.setdefault(ERRORS[code].status, []).append(code)
    return {
        status: {"model": ErrorResponse, "description": "Error codes: " + ", ".join(sorted(set(names)))}
        for status, names in by_status.items()
    }


def build_openapi(app: FastAPI) -> dict[str, Any]:
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(title=app.title, version=app.version, description=app.description, routes=app.routes)
    for path in schema["paths"].values():
        for op in path.values():
            if _is_default_422(op["responses"].get("422")):
                del op["responses"]["422"]
    for name in ("HTTPValidationError", "ValidationError"):
        schema.get("components", {}).get("schemas", {}).pop(name, None)
    app.openapi_schema = schema
    return schema


def _is_default_422(resp: dict[str, Any] | None) -> bool:
    if not resp:
        return False
    ref = resp.get("content", {}).get("application/json", {}).get("schema", {}).get("$ref", "")
    return bool(ref.endswith("/HTTPValidationError"))


def render_openapi_json(app: FastAPI) -> str:
    return json.dumps(build_openapi(app), indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def render_error_catalogue() -> str:
    lines = [
        "# Error catalogue",
        "",
        "Generated from `app/domain/errors.py` by `python -m app.export_docs`. Do not edit by hand.",
        "",
        'Every error response is `{"error": {"code": "...", "message": "..."}}`.',
        "Match on `code`, never on the message.",
        "Codes never change or get reused after the pilot starts.",
        "",
        "| Code | HTTP | Message shown to the user | What to do |",
        "| --- | --- | --- | --- |",
    ]
    for code, spec in ERRORS.items():
        lines.append(f"| `{code}` | {spec.status} | {spec.message} | {spec.action} |")
    return "\n".join(lines) + "\n"
