"""One error shape for every failure: {"error": {"code": ..., "message": ...}} (story 04).

Covers our own errors, framework validation errors, unknown routes and anything unexpected. Nothing here ever
echoes a submitted value: field names only, so tokens and file contents cannot leak into responses or logs.
"""

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.domain.errors import ApiError

log = logging.getLogger("app.errors")


class BodyTooLarge(StarletteHTTPException):
    """Raised while the request body is still arriving (see app.api.body_limit). Carries the limit for the message."""

    def __init__(self, limit_mb: int) -> None:
        super().__init__(status_code=413)
        self.limit_mb = limit_mb


def error_response(err: ApiError) -> JSONResponse:
    return JSONResponse(status_code=err.status, content={"error": {"code": err.code, "message": err.message}})


async def api_error_handler(_: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, ApiError)
    return error_response(exc)


async def validation_error_handler(_: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, RequestValidationError)
    fields = sorted({".".join(str(p) for p in e["loc"][1:]) or str(e["loc"][0]) for e in exc.errors()})
    return error_response(ApiError("VALIDATION_ERROR", fields=", ".join(fields) or "solicitud"))


async def http_error_handler(_: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, StarletteHTTPException)
    if isinstance(exc, BodyTooLarge):
        return error_response(ApiError("FILE_TOO_LARGE", limit_mb=exc.limit_mb))
    if exc.status_code == 404:
        return error_response(ApiError("NOT_FOUND"))
    if exc.status_code == 405:
        return error_response(ApiError("METHOD_NOT_ALLOWED"))
    if exc.status_code >= 500:
        return error_response(ApiError("INTERNAL_ERROR"))
    return error_response(ApiError("VALIDATION_ERROR", fields="solicitud"))


async def unexpected_error_handler(request: Request, exc: Exception) -> JSONResponse:
    # Type and route only: the exception text may contain file names or SQL parameters.
    log.error("unhandled %s on %s %s", type(exc).__name__, request.method, request.url.path)
    return error_response(ApiError("INTERNAL_ERROR"))


def install(app: FastAPI) -> None:
    app.add_exception_handler(ApiError, api_error_handler)
    app.add_exception_handler(RequestValidationError, validation_error_handler)
    app.add_exception_handler(StarletteHTTPException, http_error_handler)
    app.add_exception_handler(Exception, unexpected_error_handler)
