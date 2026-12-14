"""One correlation id per request and one `request` log line (story 16).

The id comes from the caller's `X-Correlation-Id` when it is plain (letters, digits, `._-`, up to 64), otherwise a new
one is made. It is put back into the request headers so the handlers and the audit log see the same value, stored in a
context variable so every log line carries it, and returned in the response header.
"""

import logging
import uuid

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.observability import correlation_id_var, emit, now_ms, safe_correlation_id

log = logging.getLogger("app.request")
HEADER = b"x-correlation-id"


class CorrelationMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = [(k, v) for k, v in scope["headers"] if k != HEADER]
        incoming = next((v.decode("latin-1") for k, v in scope["headers"] if k == HEADER), None)
        corr = safe_correlation_id(incoming) or str(uuid.uuid4())
        headers.append((HEADER, corr.encode("ascii")))
        scope = {**scope, "headers": headers}
        token = correlation_id_var.set(corr)
        started = now_ms()
        status = 500

        async def send_with_id(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                message = {**message, "headers": [*message.get("headers", []), (HEADER, corr.encode("ascii"))]}
            await send(message)

        try:
            await self.app(scope, receive, send_with_id)
        finally:
            route = scope.get("route")
            emit(
                log,
                "request",
                method=scope["method"],
                route=getattr(route, "path", None) or "unmatched",  # the template, never the real path or query
                status=status,
                duration_ms=round(now_ms() - started, 1),
            )
            correlation_id_var.reset(token)
