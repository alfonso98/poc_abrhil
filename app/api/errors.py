from fastapi import Request
from fastapi.responses import JSONResponse

from app.domain.errors import ApiError


async def api_error_handler(_: Request, exc: Exception) -> JSONResponse:
    assert isinstance(exc, ApiError)
    return JSONResponse(status_code=exc.status, content={"error": {"code": exc.code, "message": exc.message}})
