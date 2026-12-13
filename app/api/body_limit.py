"""Stop oversized uploads while they arrive, not after (story 08).

The multipart parser behind FastAPI receives the whole body before our handler runs, so without this a 5 GB upload
would be received in full before it is refused. This middleware sets a hard cap on the upload request (the biggest
allowed file plus framing):
- a declared Content-Length over the cap is refused at once, before reading a byte of the body;
- a body with no length, or a lying one, is cut off as soon as the bytes received pass the cap.

The exact per-purpose limit (5, 50 or 100 MB) is still checked by the handler and again while streaming to storage; the
AKS ingress should enforce the same cap one hop earlier (see docs/deployment-notes.md).
"""

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import config
from app.domain.errors import ApiError

from .errors import BodyTooLarge, error_response

UPLOAD_PATH = "/api/v1/files"


def upload_body_cap() -> int:
    return max(config.PURPOSE_LIMITS.values()) + config.BODY_OVERHEAD


class BodyLimitMiddleware:
    def __init__(self, app: ASGIApp, max_bytes: int | None = None) -> None:
        self.app = app
        self.max_bytes = max_bytes or upload_body_cap()

    @property
    def limit_mb(self) -> int:
        return max(config.PURPOSE_LIMITS.values()) // config.MB

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope["method"] != "POST" or scope["path"] != UPLOAD_PATH:
            await self.app(scope, receive, send)
            return

        declared = dict(scope["headers"]).get(b"content-length")
        if declared and declared.isdigit() and int(declared) > self.max_bytes:
            response = error_response(ApiError("FILE_TOO_LARGE", limit_mb=self.limit_mb))
            response.headers["connection"] = "close"
            await response(scope, receive, send)
            return

        received = 0

        async def counting_receive() -> Message:
            nonlocal received
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_bytes:
                    raise BodyTooLarge(self.limit_mb)
            return message

        await self.app(scope, counting_receive, send)
