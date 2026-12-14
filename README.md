# Abrhil File Service

Upload once, scan with Defender for Storage, use a file only when it is clean.

**Faked for now** (in `app/adapters/fakes/`, never shipped to production): Blob Storage and Defender.
**Simplified:** identity uses signed tokens from our own issuer until the Knox endpoint exists (`docs/identity-contract.md`).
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

Real adapters (Azure Blob, Defender results) arrive with backlog stories 07 and 10, Knox when its endpoint exists, and implement the ports in `app/domain/ports.py`.

## API contract

`docs/api-contract.md` explains the calls, the single error shape and the file states. `docs/openapi.json` and
`docs/error-catalogue.md` are generated (`uv run python -m app.export_docs`) and a test fails when they are out of date.
`module` (`presupuestos` or `cursos`) is required on upload.

## Azure Blob adapter

`app/adapters/azure_blob.py` implements the storage port with the Azure SDK: 4 MiB blocks so memory stays flat, writes that
never overwrite (`If-None-Match: *`), reads conditional on the ETag registered at upload, paths always `{tenant}/{file_id}`,
no metadata or tag writes (the service identity cannot write tags). An outage raises `StorageError`; it is never read as
"blob missing".

| Setting | Meaning |
| --- | --- |
| `STORAGE_ADAPTER=azure`, `SCAN_ADAPTER=azure` | Use the real adapters (they must be chosen together). |
| `AZURE_STORAGE_ACCOUNT_URL` | `https://<account>.blob.core.windows.net` (see `infra/` outputs). |
| `AZURE_STORAGE_CONTAINER` | Default `quarantine`. |
| `AZURE_AUTH` | `workload_identity` (default, AKS), `default` (your `az login`, for developers) or `emulator` (Azurite only, refused in production). |

The same contract tests (`tests/test_storage_contract.py`) run against the fake store and Azurite (`npx azurite-blob
--skipApiVersionCheck`, or `docker compose --profile azurite up -d azurite`; CI starts it). They also run against a real
storage account when `AZURE_TEST_ACCOUNT_URL` is set and you are signed in with `az login`; a test container is created and
deleted each run. Do not point it at the production account.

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
- Adapters are chosen with `IDENTITY_ADAPTER`, `STORAGE_ADAPTER` and `SCAN_ADAPTER` (identity: `jwt`; storage and scan: `fake` or `azure`, `azure` not implemented yet).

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

Useful settings: `MOCK_SCAN_DELAY_SECONDS` (default 8), `SCAN_WAIT_SECONDS` (default 120), `IDENTITY_JWT_SECRET`.
Deploy to AKS: `deploy/deploy.sh` (see `docs/deployment-notes.md`). Reconcile job (CronJob equivalent): `uv run python -m app.reconcile [--batch N] [--tenant ID]`. One pass: looks at files waiting for a scan (including `SCAN_REVIEW_REQUIRED`, never deleting those), fails uploads older than `UPLOAD_TIMEOUT_SECONDS`, retries failed deletions. Oldest-checked files go first, so a backlog bigger than `RECONCILE_BATCH` (default 100) is covered over several runs. A database lock stops two passes overlapping. Exit code 0 = fine, 1 = some file failed (the rest were still handled), 2 = the pass could not run. Tests: `uv run pytest` (they use a temporary database and fast fake scans; no server needed).

## Identity (simplified until Knox)

Callers send `Authorization: Bearer <token>` and `x-tenant-id`. Tokens are signed (HS256) with `IDENTITY_JWT_SECRET`
(at least 32 bytes, from the secret store, never committed; `docker-compose.yml` has a development value). A token carries
the user (`sub`), a `role` (`user`, `admin` or `approver`) and the list of `tenants` the user may act on. The
`x-tenant-id` header must be one of them, otherwise `403 TENANT_MISMATCH`.

| Role | Can open |
| --- | --- |
| `user` | their own files |
| `admin` | every file of each tenant in their list (one tenant per call, chosen with `x-tenant-id`) |
| `approver` | only what an active grant allows (one file or the whole tenant), set by an admin through `/api/v1/grants`, plus their own uploads |

No role skips the scan: only `CLEAN` files can be downloaded or used.

Issue a token for local runs or the demo (it prints to the screen only; do not paste tokens into chats or tickets):

```bash
export IDENTITY_JWT_SECRET=dev-local-only-secret-not-for-production-0123456789   # the compose value
uv run python -m app.issue_token --user ana --role user --tenants acme
uv run python -m app.issue_token --user dani --role admin --tenants acme,globex --hours 2
```

## Insomnia

Import `insomnia/file-service.insomnia.json`, issue one token per demo user (above) and paste each into its environment.
Run Insomnia with the project folder as reference: in requests 1-4, re-pick the file from `samples/` if the path does not resolve.

| Environment | User | Tenant | Role |
| --- | --- | --- | --- |
| Ana | ana | acme | user |
| Beto | beto | acme | approver |
| Dani | dani | acme | admin |
| Carla | carla | globex | user |

## Demo script (about 5 minutes)

1. **Ana** - run *1. Upload*. Returns `202 PENDING_SCAN` immediately. Copy `file_id` into the environment.
2. Run *5. Status* and *7. Download* right away: not usable / blocked. After ~8 s, Status returns `CLEAN`.
3. *6. Verify* returns `all_usable: true` - what a consumer backend (Presupuestos) calls before confirming.
4. *2. Upload (FIXED key)* twice: same `file_id`, no second transfer. Change the file and resend: `409`.
5. **Dani** (admin) - Status/Download Ana's file: allowed. **Beto** (approver, no grant): `404`. **Carla** (other company): `404`. Tenant header not in the token: `403`.
   Then **Dani** gives Beto a grant (*Grants / Create grant*, file or whole tenant): Beto can now open it. Revoke it and Beto gets `404` again.
6. **Ana** - *3. Upload eicar.txt* (create `samples/eicar.txt` yourself with the public EICAR test string; it is not committed because antivirus tools flag it), poll: `MALICIOUS`, content deleted. *4. stuck.txt*: after the wait (`SCAN_WAIT_SECONDS`) `SCAN_REVIEW_REQUIRED`; a file named `protected.txt` shows `REJECTED`.
7. **Dani** - *8. Audit trail* (admin only, POC) shows who did what, with correlation ids and no file names.

## Data model (`app/domain/models.py`)

- `files`: id, tenant_id, uploader_id, idempotency_key (unique with tenant+uploader), purpose, module, original_name (never used as a path), blob_path `{tenant}/{file_id}`, size, sha256, etag, state, state_reason, scan_result, scan_deadline_at, deletion_state, revision (optimistic lock), timestamps.
- `audit_log`: append-only; tenant, file_id (no FK, audit outlives content), actor, action, result, detail, correlation_id.

## Not in the POC (per the plan)

Real Knox (needed before real pilot users) and Azure adapters (stories 07, 10), 7z/rar encrypted-archive check (zip only), ingress limits (see `docs/deployment-notes.md`), metrics, second safeguard for the scan bypass (the fake adapters are the bypass here; see the production guard above).

## Deploy on Railway

1. Push this folder to a GitHub repo. In Railway: **New Project > Deploy from GitHub repo** (it detects the `Dockerfile` and `railway.json`).
2. **+ New > Database > PostgreSQL**. In the app service, add variable `DATABASE_URL` = `${{Postgres.DATABASE_URL}}` (reference variable). `railway.json` runs the migrations before each deploy (`preDeployCommand`); if tables are missing after a deploy, run `uv run --no-dev python -m app.migrate` once from the service shell.
3. Add a **Volume** to the app service, mount path `/data` (keeps mock Blob files across deploys).
4. Variables to set: `IDENTITY_JWT_SECRET` (any random value of 32+ characters; keep it private, it signs every token), `MOCK_SCAN_DELAY_SECONDS=8`, `SCAN_WAIT_SECONDS=60` (shorter than the default so the stuck demo is quick).
5. **Settings > Networking > Generate Domain**. Open `https://<domain>/docs` to try the API; in Insomnia set `base_url` to the same domain.

Tokens come from `python -m app.issue_token` with the same secret. Share a demo token only with people who should use the demo.

## Scan log cross-check

The Defender tags can be forged by anyone who can write tags, so a file becomes `CLEAN` only when Defender's own log in
Log Analytics (table `StorageMalwareScanningResults`) also says clean for the same blob and ETag. The service reads it with
the `Log Analytics Reader` role on the workspace. Settings: `SCAN_CROSS_CHECK` (`on` by default, `off` only for local runs,
refused in production), `SCAN_LOG_WORKSPACE_ID` (the workspace id, a GUID: output `logAnalyticsCustomerId` of the Bicep),
`SCAN_LOG_LOOKBACK_DAYS` (14). The workspace keeps 90 days (`logRetentionDays`). Log rows can arrive a little after the tag;
the file simply stays `PENDING_SCAN` until then. Locally the fake adapters include a fake log, so nothing changes in the demo.
