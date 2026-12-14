# Pilot launch and rollback (story 20)

Acceptance owners: Alf and the stakeholder. The Presupuestos owner decides when to switch the flag; Alf runs the service side.

## Status of the two gates

| Gate | Needed for | State |
|---|---|---|
| Real Knox adapter replaces the local signed tokens (story 05) | Any real user | **Open.** Until it is built the pilot is an internal demo with tokens issued by `python -m app.issue_token`. |
| Azure live with real Defender | Any real file | **Done in dev** (EICAR blocked, clean file usable). Repeat the live suite on the environment used for the pilot. |
| Alert email is a real address | Anyone being paged | **Open.** `alertEmail` in `infra/dev.bicepparam` is a placeholder. |
| Presupuestos integration (stories 17 and 18) and its feature flag | Any pilot user | **Open.** Lives in the Presupuestos code base, see `docs/presupuestos-integration.md`. |

Nothing below is "go" until the four are closed. Any path that uses a non-clean file blocks the launch (story 19).

## Before the first pilot user (checklist)

- [ ] Real Knox adapter in place and `IDENTITY_JWT_SECRET` no longer the way users sign in.
- [ ] `uv run pytest livetests -v` and `LIVE_LOAD=1` pass on this environment; `LIVE_AZ=1` and `LIVE_DRILLS=1` runs done; sign-off table in `docs/live-tests.md` filled in.
- [ ] Alert email set and one alert received for real (do manual drill 4 in `docs/live-tests.md`).
- [ ] Rollback rehearsed (below) and the date written here: ____
- [ ] Two replicas and an autoscaler, or an explicit decision to launch with one (the dev cluster has one node and one replica).
- [ ] TLS and a real domain, or an explicit decision to pilot on the plain HTTP address inside the company network only.
- [ ] Secrets moved to Key Vault, or an explicit decision to stay with Kubernetes Secrets for the pilot.
- [ ] Support window and recovery time agreed with Infra and Security (open in the implementation plan).
- [ ] Group for the first week named (3 to 5 Presupuestos users). Pilot runs next to a module still on the old flow; Presupuestos keeps the old flow for everyone outside the group.

## Switching on

1. Presupuestos flag on for the named group only (their side).
2. Alf watches for the first day: `python -m app.ops_report` in the morning and in the afternoon, the alert inbox, the `api-latency.kql` tile.
3. After one clean week, widen the group. Historical files are not touched or migrated.

## Rollback

Two levers, from gentle to strong. Use the gentle one first.

**1. Presupuestos flag off (their side).** New uploads go to the old flow. Nothing changes in this service. Files already
uploaded here keep their state and keep working: a record that stored a `file_id` can still be shown and downloaded through this
service.

**2. Pause new uploads in this service (`UPLOADS_ENABLED=false`).** Use it when the service itself is the problem (scanning broken,
cap reached, an incident). New uploads answer 503 `UPLOADS_DISABLED` (Spanish message: loads are paused, files already uploaded
remain available). Status, verify, download and the reconcile job keep running.

```bash
kubectl -n file-service patch configmap file-service-config --type merge -p '{"data":{"UPLOADS_ENABLED":"false"}}'
kubectl -n file-service rollout restart deployment/file-service-api
# back on:
kubectl -n file-service patch configmap file-service-config --type merge -p '{"data":{"UPLOADS_ENABLED":"true"}}'
kubectl -n file-service rollout restart deployment/file-service-api
```

### What stays true after a rollback

| Question | Answer |
|---|---|
| Are issued `file_id`s kept? | Yes. Nothing is deleted or rewritten by either lever. |
| Can an issued, clean file be downloaded? | Yes, through `GET /api/v1/files/{file_id}/download` with the user's token, as before. The service must stay up for this: do not delete the deployment, the database or the storage account. |
| What happens to a file still waiting for its scan? | The reconcile job keeps resolving it. It becomes `CLEAN` or stays blocked on its own. |
| Can an unapproved file be used? | No. `PENDING_SCAN`, `SCAN_REVIEW_REQUIRED`, `MALICIOUS`, `REJECTED` and `UPLOAD_FAILED` stay blocked in every lever. There is no override. |
| Can a module use a reference after going back to the old flow? | Only through this service. The old flow does not know these ids. A record created in the pilot keeps pointing to this service. |
| Do other companies see anything new? | No. Tenant isolation does not depend on the switch. |
| Full removal of the service | Not a rollback. It needs a separate decision: export or confirm each issued file first, then follow the retention rules. |

### Rehearsal (required before go-live, repeat after any big change)

```bash
LIVE_DRILLS=1 uv run pytest livetests/test_drills.py -k rollback_rehearsal -v
```

It uploads a clean file and a test virus, pauses uploads, checks that a new upload is refused, the clean file downloads and
verifies, the virus stays blocked, another company still sees nothing, and then switches uploads back on. Write the date and the
result in the checklist above and attach `livetests/report.md`. The same behavior is also covered without a cluster in `tests/test_rollback.py`.

## Exit criteria (BRD section 7)

The BRD itself is not in this repository, so this table lists what the pilot has to show in testable terms taken from the
backlog and the user stories. The BRD owner confirms it matches section 7 before sign-off.

| Criterion | Evidence | Status |
|---|---|---|
| No file is usable unless a clean verdict matches its exact content | Live suite (forged tag, overwrite), `tests/test_scan*.py` | Live part open until run |
| Uploads answer right away and retries never duplicate | `test_upload.py`, live repeated key | Done in tests; live open |
| Another company sees nothing | `test_api.py`, live cross-tenant | Done in tests; live open |
| Verify of 100 files under the agreed limit | `LIVE_LOAD` test | Open |
| Metrics and alerts for overdue files, reconcile, lack of results; no tokens or bytes in logs | Story 16, `tests/test_observability.py` | Code done; alerts untested on real data |
| Rejected content deleted, failed deletes retried | `test_reconcile_job.py` | Done in tests; live open |
| Runbook, error guide, API contract approved | `docs/runbook.md`, `docs/error-catalogue.md`, `docs/api-contract.md` | Waiting for approval |
| Rollback rehearsed | Rehearsal above | Open |
| Pilot beside a module on the old flow | Presupuestos flag | Open |
| Acceptance by Alf and the stakeholder | `docs/live-tests.md` sign-off | Open |

## Adoption plan (first two weeks)

| When | Who | What |
|---|---|---|
| Before day 1 | Presupuestos owner | Tell the group what changes: one upload, a wait while the file is checked, clear messages when a file is blocked (see the Spanish error table in `docs/presupuestos-integration.md`). |
| Day 1 to 5 | Alf | Morning and afternoon `ops_report`; answer every blocked-file question the same day; keep a list of questions. |
| End of week 1 | Alf, stakeholder | 20 minute review: counts per state, slowest verdict, any alert, any user complaint. Decide: widen, hold or roll back. |
| Week 2 | Presupuestos owner | Widen the group if the review was clean. |
