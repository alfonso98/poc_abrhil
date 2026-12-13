from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .api import errors
from .api.body_limit import BodyLimitMiddleware
from .api.grants import router as grants_router
from .api.openapi import build_openapi
from .api.routes import router
from .wiring import build_ports


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.ports = build_ports()  # refuses to start in production with fake adapters
    yield


app = FastAPI(
    title="Abrhil File Service",
    version="0.2.0",
    lifespan=lifespan,
    description="Local and test runs use fake Knox, Blob and Defender adapters. See README for demo tokens.",
)
errors.install(app)
app.add_middleware(BodyLimitMiddleware)
app.include_router(router)
app.include_router(grants_router)
app.openapi = lambda: build_openapi(app)  # type: ignore[method-assign]


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
