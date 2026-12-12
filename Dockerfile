FROM python:3.14-slim

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

WORKDIR /srv
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never PYTHONUNBUFFERED=1

# Dependencies first, so code changes don't reinstall them
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --frozen --no-dev --no-install-project

COPY app ./app
COPY alembic.ini ./
COPY migrations ./migrations

# Decision Q13: the production image is built WITHOUT the fake adapters:
#   docker build --build-arg INCLUDE_FAKES=false .
# The default keeps them so the Railway demo and local compose keep working.
ARG INCLUDE_FAKES=true
RUN if [ "$INCLUDE_FAKES" = "false" ]; then rm -rf app/adapters/fakes; fi

# Fake blob files live here. On Railway, mount a Volume at /data.
ENV BLOB_ROOT=/data/blobs
RUN mkdir -p /data

EXPOSE 8000
# One image, three modes chosen with APP_MODE: api (default), reconcile, migrate. Railway injects $PORT.
CMD ["uv", "run", "--no-dev", "python", "-m", "app"]
