# Live tests (story 19)

The suite in `livetests/` talks to the deployed service over HTTP. It does not start anything and it does not run in CI.
Tokens are signed from `IDENTITY_JWT_SECRET` inside the test process and are never printed.

## Run it (Cloud Shell, from the repo root)

```bash
uv sync
export LIVE_BASE_URL=http://abrhil-files-4fd939b1.eastus.cloudapp.azure.com
read -rs IDENTITY_JWT_SECRET && export IDENTITY_JWT_SECRET      # type it, it is not echoed
uv run pytest livetests -v                                        # safety + speed, about 20 minutes (waits for real scans)
LIVE_LOAD=1 uv run pytest livetests -v                            # adds 3 big uploads, a 100 MB video, verify with 100 files
LIVE_DRILLS=1 uv run pytest livetests/test_drills.py -v           # restarts the API pod once (needs kubectl on the cluster)
LIVE_AZ=1 LIVE_STORAGE_ACCOUNT=stabrhildevq6o7tcpuvhzcm uv run pytest livetests/test_safety.py -v
```

The `LIVE_AZ` tests need a login that may write blob data and tags (your own, not the service identity). They check that
a forged "clean" tag does not unblock a virus and that overwriting a clean blob stops the file from being usable.
`livetests/report.md` is written after every run (git-ignored). Attach it to the sign-off.

Files created by the suite belong to tenants `live-acme` and `live-globex`, never to a real tenant.

## What each part proves

| Scenario (backlog list) | Test |
|---|---|
| Clean file, byte-exact download | `test_a_clean_file_becomes_usable_and_downloads_byte_for_byte` |
| Test virus (EICAR) | `test_a_test_virus_is_blocked_and_cannot_be_downloaded` |
| Encrypted zip / 7z | `test_an_encrypted_zip_is_refused…`, `test_an_encrypted_7z_is_accepted_then_ends_rejected…` |
| Nested zip | `test_a_nested_zip_is_accepted_and_ends_in_a_final_state…` |
| Repeated key | `test_the_same_idempotency_key_returns_the_same_file…` |
| Overwrite | `test_overwriting_a_clean_blob_is_noticed…` (`LIVE_AZ`) |
| Forged tags | `test_a_forged_clean_tag_does_not_unblock_a_virus` (`LIVE_AZ`) |
| Another company | `test_another_company_sees_nothing…` |
| Status p95 under 500 ms | `test_status_answers_in_under_half_a_second_p95` |
| Download first byte under 1 s | `test_download_starts_in_under_one_second` |
| Time to verdict within the wait | `test_the_first_clean_file_reached_its_verdict…` |
| 3 concurrent 50 MB uploads, 100 MB video | `LIVE_LOAD` tests |
| Verify 100 files under 3 s | `test_verify_with_100_files_is_fast_and_exact` (`LIVE_LOAD`) |
| Restart mid-upload | `test_restarting_the_api_during_an_upload…` (`LIVE_DRILLS`) |

Not covered by an automatic test (no unscannable, late-result or no-result file can be produced on demand against real
Defender; those paths are covered by the Script-based tests in `tests/test_scan.py` and `tests/test_scan_log.py`):
unscannable file, result that never arrives, result that arrives late. Watch for them in the real alerts instead
(`overdue-pending`, `SCAN_REVIEW_REQUIRED` count in `ops_report`).

## Drills run by hand (they break something on purpose; do them once, in a quiet hour)

Write down the time, what you did, what you saw and what you did to recover.

1. **Database fails after the Blob write.** `kubectl -n file-service scale deployment/file-service-api --replicas=0`, then in the
   portal stop the PostgreSQL server for 2 minutes, start it, scale the API back to 1. Expected: uploads started during the outage
   fail with a clear error and no file shows as usable; after the start the next reconcile run reports 0 errors and
   leftover blobs have no row (nothing readable through the API). Check `reconcile-errors` fired or not.
2. **Knox down.** Not possible until the real Knox adapter exists (gate in `docs/pilot-launch.md`). With the Knox adapter set to fail,
   every call must answer 503 `IDENTITY_UNAVAILABLE` and never 200.
3. **Scan cap reached.** Do not push 100 GB. Temporarily lower the cap in Defender settings to a tiny value, upload a file,
   confirm it stays `PENDING_SCAN` then `SCAN_REVIEW_REQUIRED`, never `CLEAN`; restore the cap. The `scan-cap` alert is tested by
   the same lowering (its threshold is 75 percent of the `defenderMonthlyCapGb` parameter, not of the portal value, so
   expect no alert from this step; it only proves the file service behavior).
4. **Reconcile stopped.** `kubectl -n file-service patch cronjob file-service-reconcile -p '{"spec":{"suspend":true}}'`, wait 16 minutes,
   confirm the `reconcile-silent` email arrives, then `...{"suspend":false}`.

## Sign-off (the stakeholder fills this in)

| Check | Result | Date | Name |
|---|---|---|---|
| Default run passed (report attached) | | | |
| Load run passed | | | |
| Forged tag / overwrite run passed | | | |
| Restart drill passed | | | |
| Manual drills 1, 3, 4 done and written down | | | |
| Open failures and their decision | | | |
