# Abrhil File Service

Upload once, scan with Defender for Storage, use a file only when it is clean.

**Faked for now** (in `app/adapters/fakes/`, never shipped to production): Knox auth, Blob Storage and Defender.
**Real:** API contract, state machine, DB model, idempotency, limits, tenant isolation, role access, ETag check, audit log.

## Code layout

```
app/
  api/        HTTP only: routes, dependencies, error handler
  domain/     rules and models: state machine, access, audit; ports (interfaces) for the outside world
  adapters/
    fakes/    fake identity, storage and scan adapters (local and tests only)
  config.py   settings from environment variables
  db.py       engine and sessions
  wiring.py   builds the adapters at startup (composition root)
  main.py     the FastAPI app
  reconcile.py  the CronJob entry point
tests/        pytest suite (ported from the POC smoke test)
```

Real adapters (Knox identity, Azure Blob, Defender results) arrive with backlog stories 05, 07 and 10 and implement the ports in `app/domain/ports.py`.

## Quality gates

Python 3.14 (see `.python-version`), dependencies locked with uv. CI runs these on every push and pull request:

```bash
uv sync
uv run ruff check . && uv run ruff format --check .
uv run mypy                # strict
uv run lint-imports        # layer rules, see [tool.importlinter] in pyproject.toml
uv run pytest
```

Layer rules: `api` and `adapters` never import each other, both sit above `domain`, `domain` has no web framework imports, and no production module imports `app.adapters.fakes` directly.

## Fake adapters never run in production (decision Q13)

- `ENVIRONMENT=production` with any adapter set to `fake` makes the service refuse to start.
- The production image is built without the fakes: `docker build --build-arg INCLUDE_FAKES=false .` (CI checks this).
- The default build keeps them, which is what the Railway demo and `docker compose` use. Do not set `ENVIRONMENT=production` on the demo.
- Adapters are chosen with `IDENTITY_ADAPTER`, `STORAGE_ADAPTER` and `SCAN_ADAPTER` (`fake` or `azure`; `azure` is not implemented yet).

## Run

```bash
uv sync
uv run uvicorn app.main:app --reload      # http://127.0.0.1:8000/docs
```

Or with PostgreSQL and the fake adapters in containers:

```bash
docker compose up --build                 # API on http://localhost:8000/docs
docker compose run --rm reconcile         # one reconcile pass
```

SQLite by default (`./data`). For PostgreSQL (uses the `file_service` schema):
`DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/files uv run uvicorn app.main:app`

Useful settings: `MOCK_SCAN_DELAY_SECONDS` (default 8), `SCAN_WAIT_SECONDS` (default 60), `ROLES_CAN_OPEN_OTHERS` (default `approver,manager`).
Reconcile job (CronJob equivalent): `uv run python -m app.reconcile`. Tests: `uv run pytest` (they use a temporary database and fast fake scans; no server needed).

## Insomnia

Import `insomnia/file-service.insomnia.json`. Use the environment dropdown to switch user.
Run Insomnia with the project folder as reference: in requests 1-4, re-pick the file from `samples/` if the path does not resolve.

| Token | User | Tenant | Roles |
| --- | --- | --- | --- |
| token-ana | ana | acme | uploader |
| token-beto | beto | acme | approver (can open others' files) |
| token-dani | dani | acme | auditor (reads audit trail) |
| token-carla | carla | globex | uploader |
| token-expired | - | - | always 401 |

## Demo script (about 5 minutes)

1. **Ana** - run *1. Upload*. Returns `202 PENDING_SCAN` immediately. Copy `file_id` into the environment.
2. Run *5. Status* and *7. Download* right away: not usable / blocked. After ~8 s, Status returns `CLEAN`.
3. *6. Verify* returns `all_usable: true` - what a consumer backend (Presupuestos) calls before confirming.
4. *2. Upload (FIXED key)* twice: same `file_id`, no second transfer. Change the file and resend: `409`.
5. **Beto** - Status/Download Ana's file: allowed by role. **Carla** (other company): `404`. Tenant header mismatch: `403`.
6. **Ana** - *3. Upload eicar.com*, poll: `MALICIOUS`, content deleted. *4. stuck.txt*: after 60 s `SCAN_REVIEW_REQUIRED`.
7. **Dani** - *8. Audit trail* shows who did what, with correlation ids and no file names.

## Data model (`app/domain/models.py`)

- `files`: id, tenant_id, uploader_id, idempotency_key (unique with tenant+uploader), purpose, module, original_name (never used as a path), blob_path `{tenant}/{file_id}`, size, sha256, etag, state, state_reason, scan_result, scan_deadline_at, deletion_state, revision (optimistic lock), timestamps.
- `audit_log`: append-only; tenant, file_id (no FK, audit outlives content), actor, action, result, detail, correlation_id.

## Not in the POC (per the plan)

Real Knox and Azure adapters (stories 05, 07, 10), Alembic (story 03), 7z/rar encrypted-archive check (zip only), ingress limits, metrics, the role list for Presupuestos (placeholder in config), second safeguard for the scan bypass (the fake adapters are the bypass here; see the production guard above).

## Deploy on Railway

1. Push this folder to a GitHub repo. In Railway: **New Project > Deploy from GitHub repo** (it detects the `Dockerfile` and `railway.json`).
2. **+ New > Database > PostgreSQL**. In the app service, add variable `DATABASE_URL` = `${{Postgres.DATABASE_URL}}` (reference variable).
3. Add a **Volume** to the app service, mount path `/data` (keeps mock Blob files across deploys).
4. Variables to set: `MOCK_SCAN_DELAY_SECONDS=8`, `SCAN_WAIT_SECONDS=60`.
5. **Settings > Networking > Generate Domain**. Open `https://<domain>/docs` to try the API; in Insomnia set `base_url` to the same domain.

Note: the demo tokens are public in this README, so keep the URL private.
