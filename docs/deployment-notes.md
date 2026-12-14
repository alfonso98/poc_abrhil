# Deployment notes (collected while building; story 15 turns these into manifests)

## Upload size limits must match at every hop

| Hop | Setting | Value |
| --- | --- | --- |
| AKS ingress (NGINX) | `nginx.ingress.kubernetes.io/proxy-body-size` | `101m` (biggest allowed file, 100 MB, plus the multipart framing) |
| API middleware | `BodyLimitMiddleware` (`app/api/body_limit.py`) | same cap, derived from `PURPOSE_LIMITS` + `BODY_OVERHEAD` |
| Handler | per purpose: 5, 50 or 100 MB | checked from the multipart size, then again while streaming to storage |

The ingress is the first line: it refuses a big body before it reaches a pod. The middleware protects the pod when
something skips the ingress. Neither can know the purpose, so the exact 5 / 50 MB limits are applied by the handler, after
the body has arrived (at most about 100 MB of temporary disk per request). Set ephemeral storage limits on the pod for that.

Raise the ingress read and send timeouts above the transfer timeout (10 minutes, `UPLOAD_TRANSFER_TIMEOUT_SECONDS`).

## Upload lifecycle values

- `UPLOAD_TRANSFER_TIMEOUT_SECONDS` = 600: after this a retry with the same Idempotency-Key restarts an unfinished upload.
- `UPLOAD_TIMEOUT_SECONDS` = 3600: the reconcile job marks still-unfinished uploads `UPLOAD_FAILED` and deletes their blob.

## Files waiting for a person (`SCAN_REVIEW_REQUIRED`)

The reconcile job keeps checking these files every run and never deletes them. If the verdict never arrives, someone from the
service team decides. List them, oldest first:

```sql
SELECT id, tenant_id, module, state_reason, scan_deadline_at, last_checked_at, created_at
FROM file_service.files
WHERE state = 'SCAN_REVIEW_REQUIRED'
ORDER BY created_at;
```

Reasons `CONTENT_MISMATCH`, `TAG_LOG_MISMATCH` and similar come with an `INCIDENT` row in `file_service.audit_log`; look at those first.
The Kubernetes CronJob must use `concurrencyPolicy: Forbid` (story 15); the database lock is the second safeguard.

## Deploying to AKS (story 15)

Order, from the repository root in Azure Cloud Shell (bash):

1. Compile and preview: `az bicep build --file infra/main.bicep --stdout > /dev/null`, then
   `az deployment group what-if -g rg-abrhil-dev --name main --parameters infra/dev.bicepparam`
   (with `POSTGRES_ADMIN_PASSWORD` exported). Read the what-if: it should create the vnet, storage, AKS, registry,
   PostgreSQL and role assignments, and touch nothing in `rg-abrhil-spike` except the diagnostic settings and one role assignment.
2. Deploy with the same command and `create` instead of `what-if` (this is the point where the PostgreSQL server is created).
3. `deploy/deploy.sh`: builds the image in the registry (no local Docker, fakes excluded), creates the two Secrets,
   runs the migration job (creates the API's database role, grants it only what it needs), then applies the API,
   the reconcile CronJob and the ingress. It prints the public address.
4. Smoke test: `curl http://<address>/health`, then upload a file with a token from `python -m app.issue_token`
   (run it with the same `IDENTITY_JWT_SECRET`) and watch it go `PENDING_SCAN` to `CLEAN`.

Kubernetes Secrets (names only; values are never in this repository):

| Secret | Keys | Seen by |
| --- | --- | --- |
| `file-service-app` | `DATABASE_URL` (the API's own role), `IDENTITY_JWT_SECRET` | API pods, reconcile CronJob |
| `file-service-migrate` | `MIGRATION_DATABASE_URL` (administrator), `APP_DB_ROLE_PASSWORD` | migration Job only |

Known gaps for the pilot (see the PR): plain HTTP until a domain and certificate exist, one node and one API replica,
PostgreSQL reachable by the "allow Azure services" rule, Secrets not in Key Vault, no alerts yet (story 16).
Rotating a password means rerunning the script with the new value; the migration job resets the role's password.

### When the subscription refuses `az acr build`

Error `TasksOperationsNotAllowed`: this subscription cannot use ACR Tasks. Build the image on GitHub instead:
`.github/workflows/build-image.yml` (run it by hand from `main`), then deploy with `SKIP_BUILD=1 ./deploy/deploy.sh`.
One-time setup (an identity that can only push to this registry, only from the main branch) is in the story 15 PR description.
