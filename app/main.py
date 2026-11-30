from contextlib import asynccontextmanager

from fastapi import FastAPI

from .db import init_db
from .errors import ApiError, api_error_handler
from .routes import router


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="Abrhil File Service (POC)", version="0.1.0", lifespan=lifespan,
              description="POC: mock Knox auth, mock Blob + Defender. See README for demo tokens.")
app.add_exception_handler(ApiError, api_error_handler)
app.include_router(router)


@app.get("/health")
def health():
    return {"status": "ok"}
