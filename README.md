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

## API contract

`docs/api-contract.md` explains the calls, the single error shape and the file states. `docs/openapi.json` and
`docs/error-catalogue.md` are generated (`uv run python -m app.export_docs`) and a test fails when they are out of date.
`module` (`presupuestos` or `cursos`) is required on upload.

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

Everything in containers (PostgreSQL, migrations, the API with fake adapters):

```bash
docker compose up --build                 # migrates, then the API on http://localhost:8000/docs
docker compose run --rm reconcile         # one reconcile pass
```

Or on your machine, with only the database in a container:

```bash
docker compose up -d db                   # PostgreSQL on localhost:5432 (databases: files, files_test)
uv sync
uv run python -m app.migrate              # create or update the schema (the API never does this itself)
uv run uvicorn app.main:app --reload      # http://127.0.0.1:8000/docs
uv run pytest                             # needs the database above; uses files_test
```

## Database

PostgreSQL only, in its own `file_service` schema (tables `files`, `audit_log`, `file_grants`). The schema is changed
only by migrations in `migrations/` (Alembic); the API never creates or alters tables. The same image runs in three
modes chosen with `APP_MODE`: `api` (default), `reconcile` and `migrate`.

| Setting | Meaning |
| --- | --- |
| `DATABASE_URL` | What the API and reconcile job connect with. Default: local compose database. |
| `MIGRATION_DATABASE_URL` | Optional. A role allowed to change the schema, for the migrate job. Falls back to `DATABASE_URL`. |
| `APP_DB_ROLE` | Optional. After migrating, grant this existing role only what the API needs: read, insert and update on `files` and `file_grants`, and read and insert (no update, delete or truncate) on `audit_log`. Infra creates the role. |

Adding a change: edit the models, run `uv run alembic revision --autogenerate -m "what changed" --rev-id 0002`, review the
file, and commit both. A test fails if the models and migrations disagree.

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

Real Knox and Azure adapters (stories 05, 07, 10), 7z/rar encrypted-archive check (zip only), ingress limits, metrics, the role list for Presupuestos (placeholder in config), second safeguard for the scan bypass (the fake adapters are the bypass here; see the production guard above).

## Deploy on Railway

1. Push this folder to a GitHub repo. In Railway: **New Project > Deploy from GitHub repo** (it detects the `Dockerfile` and `railway.json`).
2. **+ New > Database > PostgreSQL**. In the app service, add variable `DATABASE_URL` = `${{Postgres.DATABASE_URL}}` (reference variable). `railway.json` runs the migrations before each deploy (`preDeployCommand`); if tables are missing after a deploy, run `uv run --no-dev python -m app.migrate` once from the service shell.
3. Add a **Volume** to the app service, mount path `/data` (keeps mock Blob files across deploys).
4. Variables to set: `MOCK_SCAN_DELAY_SECONDS=8`, `SCAN_WAIT_SECONDS=60`.
5. **Settings > Networking > Generate Domain**. Open `https://<domain>/docs` to try the API; in Insomnia set `base_url` to the same domain.

Note: the demo tokens are public in this README, so keep the URL private.
