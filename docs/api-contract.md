# API contract (v1)

Frozen in `docs/openapi.json` (generated, checked by a test) and `docs/error-catalogue.md` (generated from the code).
Change either on purpose: edit the code, run `uv run python -m app.export_docs`, and commit the result with the change.
Backward-compatible additions (new optional fields, new error codes) are fine. Renaming or removing anything is not
once the pilot starts.

## Calls

All calls need `Authorization: Bearer <token>` and `x-tenant-id`. Responses are JSON unless noted.

| Call | Purpose | Success |
| --- | --- | --- |
| `POST /api/v1/files` (multipart: `file`, `module`, `purpose`; header `Idempotency-Key`) | Upload | `202` `{file_id, state, usable, reason}` |
| `GET /api/v1/files/{file_id}/status` | State of one file | `200` same body |
| `POST /api/v1/files/verify` `{file_ids}` | Check up to 100 files at once | `200` `{all_usable, files[]}` |
| `GET /api/v1/files/{file_id}/download` | Content of a `CLEAN` file | `200` binary |

`GET /api/v1/files/{file_id}/audit` still exists for the demo but is **not part of the MVP contract**: it relies on an
`auditor` role that the three agreed roles (user, admin, approver) do not include. It is hidden from the OpenAPI file and
goes away (or becomes an admin call) with story 11.

`module` is **required**: `presupuestos` or `cursos`. `purpose` defaults to `general` (see the limits in the README).

## Uploading safely, and retrying

Send a new `Idempotency-Key` for every distinct file and reuse it when you retry the same upload.

| You send | You get |
| --- | --- |
| Same key, same file name, `purpose`, `module` and same bytes, upload finished | `202` with the same `file_id`. Nothing is transferred or stored again. |
| Same key, but any of those differ | `409 IDEMPOTENCY_KEY_REUSED` |
| Same key while the first attempt is still running | `409 UPLOAD_IN_PROGRESS`. Wait and ask for the status. |
| Same key after the first attempt failed (`UPLOAD_FAILED`) or died without finishing (10 minutes) | `202`, the same `file_id`, the upload starts over. |

Purposes and limits: `general` 50 MB (both modules), `onboarding_image` 5 MB and `onboarding_video` 100 MB (module
`cursos` only, otherwise `400 PURPOSE_NOT_ALLOWED`). A file over its limit is refused with `413 FILE_TOO_LARGE`, and a
request body over the largest limit is cut off while it is still arriving.

## One error shape

```json
{ "error": { "code": "FILE_TOO_LARGE", "message": "El archivo supera el límite de 5 MB para este tipo de carga." } }
```

Every failure uses it: our own errors, malformed requests, unknown routes (`404 NOT_FOUND`), wrong methods
(`405 METHOD_NOT_ALLOWED`) and unexpected failures (`500 INTERNAL_ERROR`, no details). Match on `code`; `message` is
Spanish text for the end user and may be reworded. The full list with HTTP status and the action to take is in
`docs/error-catalogue.md`.

Cases that keep **HTTP 400** (as in the POC): missing `Idempotency-Key`, missing or unknown `module`, unknown `purpose`,
missing `x-tenant-id`, empty or too long `file_ids`, and any request the framework rejects (`VALIDATION_ERROR`, which lists
field names, never values).

## States

| State | `usable` | Meaning | Suggested UI semaphore |
| --- | --- | --- | --- |
| `UPLOADING` | no | Bytes are still arriving | yellow |
| `PENDING_SCAN` | no | Stored, waiting for the Defender verdict | yellow |
| `SCAN_REVIEW_REQUIRED` | no | No clean verdict in time, the scanner could not finish, or content changed. A person must review (a late clean or malicious verdict still resolves it) | yellow |
| `CLEAN` | **yes** | Scanned, no threats | green |
| `MALICIOUS` | no | Threat found. Content deleted | red |
| `REJECTED` | no | Final. The file cannot be scanned and is not accepted (password-protected 7z/rar, reported by the scanner; its content is deleted). `reason` says why, e.g. `ENCRYPTED_ARCHIVE` | red |
| `UPLOAD_FAILED` | no | The upload did not finish. Upload again | red |

Only `CLEAN` is usable. No role changes that. `reason` is a stable code (`OK`, `SCAN_PENDING`, `SCAN_REVIEW_REQUIRED`,
`FILE_REJECTED`, `ENCRYPTED_ARCHIVE`, `UPLOAD_FAILED`, ...); `FILE_NOT_FOUND` appears only inside `verify`, together with state `UNKNOWN`.

## How a scan verdict becomes a state (story 10)

| Scanner says | Result |
|---|---|
| `No threats found`, newer than the last write, **and** the scan log has a clean row for the same blob and ETag | `CLEAN` (also if it arrives late, from `SCAN_REVIEW_REQUIRED`) |
| `No threats found` but the log has no row yet | waits; after the wait `SCAN_REVIEW_REQUIRED` (`SCAN_LOG_MISSING`) |
| `No threats found` but the log says malicious | `MALICIOUS`, content deleted, incident recorded (forged tag) |
| `No threats found` but the log says something else | `SCAN_REVIEW_REQUIRED` (`SCAN_SOURCES_DISAGREE`), incident recorded |
| no usable tag, but the log says malicious | `MALICIOUS`, content deleted, incident recorded (a deleted tag cannot hide malware) |
| `Malicious` | `MALICIOUS`, content deleted (also late) |
| `SAM259210` (password protected) | `REJECTED` / `ENCRYPTED_ARCHIVE`, content deleted |
| any other `SAMxxxxxx` code, or a text we have never seen | waits, then `SCAN_REVIEW_REQUIRED` (`SCAN_NOT_COMPLETED`); never clean |
| nothing, wait (`SCAN_WAIT_SECONDS`, default 120 s) over | `SCAN_REVIEW_REQUIRED` (`SCAN_TIMEOUT`) |
| a verdict older than the blob's last write | ignored, same as no verdict |
| content changed or missing (ETag differs) | `SCAN_REVIEW_REQUIRED` (`CONTENT_MISMATCH`), also from `CLEAN` |
| storage or the scan log cannot be reached | nothing changes; the next poll tries again. A clean tag is never accepted without the log while the check is on |

## Who can open a file, and access grants (story 11)

| Role | Opens |
|---|---|
| `user` | only the files they uploaded |
| `admin` | every file of the tenant in the request (`x-tenant-id`) |
| `approver` | only what an active grant covers: one file, or every file of the tenant. Files they uploaded themselves too |

- The tenant in `x-tenant-id` must be in the caller's token list. A grant in one tenant gives nothing in another.
- Nobody skips the scan: with a grant or as admin, a file that is not `CLEAN` cannot be downloaded or used.
- A file you may not open and a file that does not exist answer the same (404 `FILE_NOT_FOUND`).
- Only admins manage grants (`POST /api/v1/grants`, `GET /api/v1/grants`, `DELETE /api/v1/grants/{id}`), always in their own tenant.
  A grant can have an expiry date; without one it lasts until revoked. Revoking is immediate and repeatable (204 both times).
- Grants only matter for the `approver` role. A grant given to a plain `user` changes nothing.
- Every grant, revoke and denied access is written to the audit log.

## Download (story 12)

`GET /api/v1/files/{file_id}/download` streams the bytes through the API. There are no public URLs or SAS links.

- Needs access (see the roles above) and state `CLEAN`; anything else is 409 `FILE_NOT_USABLE` with the reason.
- The read is conditional on the ETag registered at upload. If the bytes changed, the answer is 409 `CONTENT_CHANGED`, the file
  moves to `SCAN_REVIEW_REQUIRED` and an incident is logged.
- A storage outage is 503 `STORAGE_UNAVAILABLE` and changes nothing: retry in a few minutes.
- Always `application/octet-stream`, `Content-Disposition: attachment` (plain ASCII name plus `filename*=UTF-8''...`),
  `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`. The content type the client declared at upload is not trusted.
- Every download is audited.

## Batch verify (story 13)

`POST /api/v1/files/verify` with up to 100 `file_ids` (`MAX_VERIFY_REFS`). It answers once per distinct id, in the order first
seen, plus `all_usable`. This is the call a consumer backend makes before it confirms a business record.

- Files that are not `CLEAN` yet are synced, and `CLEAN` files are checked for changed content, a few at a time
  (`VERIFY_WORKERS`, default 8), so 100 files do not take 100 round trips one after another.
- A file that does not exist and a file you may not open both come back as `UNKNOWN` / `FILE_NOT_FOUND`. Each is audited.
- If the content of a `CLEAN` file cannot be checked right now (storage or the scan log unreachable), it is reported as
  `usable: false`, `reason: STORAGE_UNAVAILABLE`, and `all_usable` is false. Nothing is changed; call again in a minute.
  The single-file `status` endpoint does not do this: it reports the stored state, because it is informational, not a gate.
- One file failing never fails the call for the others.
