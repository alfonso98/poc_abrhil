from fastapi import Request
from fastapi.responses import JSONResponse


class ApiError(Exception):
    """Every error has a stable code (BR-12). Messages may change, codes may not."""

    def __init__(self, status: int, code: str, message: str):
        self.status, self.code, self.message = status, code, message


async def api_error_handler(_: Request, exc: ApiError) -> JSONResponse:
    return JSONResponse(status_code=exc.status, content={"error": {"code": exc.code, "message": exc.message}})
