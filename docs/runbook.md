# Runbook: Abrhil file service

Who reads this: Alf (owner, first to be paged) and the stakeholder (second). Every alert below arrives by email at the
address in the `alertEmail` Bicep parameter and links back to a section here. The numbers come from the reconcile job,
which logs one `ops_snapshot` line every 5 minutes, and from the API's `request` / `audit` / `verdict` log lines.

## Look at the service right now

```bash
# the numbers (counts per state, oldest waiting file, pending deletes, ...)
kubectl -n file-service exec deploy/file-service-api -- /srv/.venv/bin/python -m app.ops_report
# the last reconcile runs
kubectl -n file-service get jobs --sort-by=.metadata.creationTimestamp | tail -5
kubectl -n file-service logs job/<job-name>
# one request end to end: copy the X-Correlation-Id from the response, then run infra/queries/trace-correlation.kql
```

Dashboards: no workbook is shipped yet. `infra/queries/health-overview.kql` and `api-latency.kql` are the two tiles to
pin in the Azure portal (Log Analytics workspace `File-Service-Logs` > Logs > Pin to dashboard).

What logs never contain: tokens, file bytes, original file names, request bodies, header values, query strings.
A new log field has to be added to `ALLOWED_FIELDS` in `app/observability.py` and passes the leak test.

## Pausing or rolling back

See `docs/pilot-launch.md`. The short version: `UPLOADS_ENABLED=false` in the `file-service-config` ConfigMap (then restart the API) stops new uploads with 503
`UPLOADS_DISABLED`; everything already issued keeps its meaning and unapproved files stay blocked.

## Alerts

All alerts evaluate every 5 minutes. Owner for every alert: Alf. If Alf cannot be reached within 1 hour, the stakeholder.

### reconcile-silent
No `ops_snapshot` line for 15 minutes. The job is not running, is stuck, or the logs are not arriving.
1. `kubectl -n file-service get cronjob,jobs,pods`. Is the CronJob suspended or are pods Pending (node CPU, see deployment notes)?
2. A stuck run holds the advisory lock; `activeDeadlineSeconds: 270` ends it. If runs end `DeadlineExceeded`, there is too much to scan: raise `--batch` or the node.
3. If jobs succeed but no lines reach the workspace: `kubectl -n kube-system get pods | grep ama-logs`. The log agent must be Running.
4. Meanwhile files stay safe (nothing becomes usable without a verdict), they just wait.

### reconcile-errors
The job ran and a file failed, or it could not start (`reconcile_failed`).
1. Read the job log: `kubectl -n file-service logs job/<job-name>`. The failing file ids are in the `audit` lines of that run.
2. `exception_type` `OperationalError` = database; `StorageError` = Blob; `ClientAuthenticationError` = workload identity.
3. Re-run once by hand: `kubectl -n file-service create job --from=cronjob/file-service-reconcile manual-$(date +%s)`.

### overdue-pending
The oldest file in `PENDING_SCAN` is older than 25 minutes (we promise a verdict within `SCAN_WAIT_SECONDS`, 15 min).
1. Is Defender enabled on the storage account and is the file in the cap? Portal > Storage account > Microsoft Defender for Cloud.
2. Is the scan log arriving? Run `StorageMalwareScanningResults | take 5` in the workspace. Ingestion is slow when empty for >15 min.
3. A file that is simply too large or encrypted ends in `REJECTED` / review by itself; wait for the next reconcile.
4. Users are not harmed: the file stays unusable. Tell the Presupuestos owner if it lasts more than an hour.

### no-verdicts
Files wait and no verdict (clean, malicious, rejected) came for 30 minutes. Same steps as overdue-pending, starting at step 1. Most likely Defender is off, the cap was reached, or the storage firewall blocks the scanner.

### incident
The service wrote an `INCIDENT` (changed bytes after upload, tags that disagree with the scan log, unexpected scan result).
1. Find it: `infra/queries/incident.kql` gives file id, tenant and code.
2. The file is already blocked. Do NOT unblock it by editing the database.
3. Read the audit trail of that file (`audit_log` rows with that `file_id`) and the storage logs around the time.
4. Decide with the stakeholder: confirmed attack (tell the tenant, keep the evidence) or explained cause (note it in the decision log).
5. The only supported way out of a blocked file is a new upload.

### scan-cap
Bytes uploaded this month passed 75% of the Defender monthly cap. This number is an estimate from our own table; Defender's meter is the truth.
1. Check the real consumption in the Defender settings for the storage account.
2. Either raise the cap in Bicep (`defenderMonthlyCapGb`) and redeploy, or tell the module owners to slow down. When the cap is reached, new files stop being scanned and wait (they do not become usable).

### forged-tags
Off until calibrated. Tags are the "clean" signal, so a write by an identity other than Defender is serious.
To turn it on: after a few real scans run `forged-tags.kql` with the identity filter removed, find the object id Defender uses for `SetBlobTags`, put it in the `scannerObjectId` parameter and redeploy. When it fires, treat it as an `incident` and also list who has tag-write on the storage account.

## Routine

- Cost: check the subscription budget email and the Container Insights ingestion once after the first week.
- Alert email: the `alertEmail` parameter in `infra/dev.bicepparam` is a placeholder until the real address is set.
- Calibrating thresholds: the 25 minute and 30 minute limits come from `SCAN_WAIT_SECONDS=900`. Change them in `infra/queries` when the wait changes.
