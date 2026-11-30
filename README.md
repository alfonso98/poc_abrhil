# Abrhil File Service - POC

First runnable version of the File API. **Mocked:** Knox auth (`app/auth.py`) and Blob Storage + Defender (`app/blob.py`, local disk).
**Real:** API contract, state machine, DB model, idempotency, limits, tenant isolation, role access, ETag check, audit log.

## Run

```bash
uv sync
uv run uvicorn app.main:app --reload      # http://127.0.0.1:8000/docs
```

SQLite by default (`./data`). For PostgreSQL (uses the `file_service` schema):
`DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/files uv run uvicorn app.main:app`

Useful settings: `MOCK_SCAN_DELAY_SECONDS` (default 8), `SCAN_WAIT_SECONDS` (default 60), `ROLES_CAN_OPEN_OTHERS` (default `approver,manager`).
Reconcile job (CronJob equivalent): `uv run python -m app.reconcile`. Smoke test: `uv run python smoke_test.py` (start the server with `MOCK_SCAN_DELAY_SECONDS=2 SCAN_WAIT_SECONDS=6`).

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

## Data model (`app/models.py`)

- `files`: id, tenant_id, uploader_id, idempotency_key (unique with tenant+uploader), purpose, module, original_name (never used as a path), blob_path `{tenant}/{file_id}`, size, sha256, etag, state, state_reason, scan_result, scan_deadline_at, deletion_state, revision (optimistic lock), timestamps.
- `audit_log`: append-only; tenant, file_id (no FK, audit outlives content), actor, action, result, detail, correlation_id.

## Not in the POC (per the plan)

Real Knox and Azure adapters, Alembic, 7z/rar encrypted-archive check (zip only), ingress limits, metrics, the role list for Presupuestos (placeholder in config), second safeguard for the scan bypass (the mock adapter is the bypass here).

## Deploy on Railway

1. Push this folder to a GitHub repo. In Railway: **New Project > Deploy from GitHub repo** (it detects the `Dockerfile` and `railway.json`).
2. **+ New > Database > PostgreSQL**. In the app service, add variable `DATABASE_URL` = `${{Postgres.DATABASE_URL}}` (reference variable).
3. Add a **Volume** to the app service, mount path `/data` (keeps mock Blob files across deploys).
4. Variables to set: `MOCK_SCAN_DELAY_SECONDS=8`, `SCAN_WAIT_SECONDS=60`.
5. **Settings > Networking > Generate Domain**. Open `https://<domain>/docs` to try the API; in Insomnia set `base_url` to the same domain.

Note: the demo tokens are public in this README, so keep the URL private.
