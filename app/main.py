from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from .api.errors import api_error_handler
from .api.routes import router
from .db import init_db
from .domain.errors import ApiError
from .wiring import build_ports


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    app.state.ports = build_ports()  # refuses to start in production with fake adapters
    init_db()
    yield


app = FastAPI(
    title="Abrhil File Service",
    version="0.2.0",
    lifespan=lifespan,
    description="Local and test runs use fake Knox, Blob and Defender adapters. See README for demo tokens.",
)
app.add_exception_handler(ApiError, api_error_handler)
app.include_router(router)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}
