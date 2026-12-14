# Presupuestos integration guide (stories 17 and 18)

Status: **kit only.** The Presupuestos code base is not in this repository, so nothing here has been run inside it.
Examples are TypeScript with `fetch` and plain pseudo-code for the backend; translate to the real stack.
Contract details: `docs/api-contract.md`. Every error code with its Spanish text: `docs/error-catalogue.md`.

## The rules the integration must keep

1. **A reference is not permission.** The backend of Presupuestos never confirms a budget (or any record) just because the
   frontend holds a `file_id`. It calls `POST /api/v1/files/verify` with every `file_id` of the record, with the user's own token
   and `x-tenant-id`, and confirms only when `all_usable` is `true`. If one file is pending or blocked, nothing is confirmed.
2. **No second antivirus call.** In migrated flows the old scan call is removed. Do not scan again.
3. **One request per file.** Each file has its own upload, its own `Idempotency-Key`, its own state.
4. **Match on `error.code`, never on the message.** The messages are in Spanish and may be reworded.
5. **The flag decides the flow.** One feature flag (per user group) picks old flow or new flow. Off means the old flow, untouched.
6. **No tokens in logs, no file names in logs** on the Presupuestos side either.

## Frontend (story 18)

States the user can see, one per file: **uploading**, **checking** (`PENDING_SCAN`), **ready** (`CLEAN`), **blocked** (the rest).

```ts
// One idempotency key per intent ("this file, in this form"), kept until the upload is settled, reused on every retry.
const key = crypto.randomUUID();

async function upload(file: File, token: string, tenant: string, key: string) {
  const body = new FormData();
  body.append("file", file);
  body.append("module", "presupuestos");
  body.append("purpose", "general");
  const r = await fetch(`${BASE}/api/v1/files`, {
    method: "POST",
    headers: { Authorization: `Bearer ${token}`, "x-tenant-id": tenant, "Idempotency-Key": key },
    body,
  });
  if (!r.ok) throw await r.json(); // { error: { code, message } }
  return r.json(); // { file_id, state: "PENDING_SCAN" | ..., usable, reason }
}

// Poll with backoff. Stop on any final state. Do not poll faster than every 2 s.
async function waitForVerdict(fileId: string, headers: HeadersInit, maxSeconds = 900) {
  const end = Date.now() + maxSeconds * 1000;
  let delay = 2000;
  while (Date.now() < end) {
    const s = await (await fetch(`${BASE}/api/v1/files/${fileId}/status`, { headers })).json();
    if (["CLEAN", "MALICIOUS", "REJECTED", "UPLOAD_FAILED", "SCAN_REVIEW_REQUIRED"].includes(s.state)) return s;
    await new Promise((res) => setTimeout(res, delay));
    delay = Math.min(delay * 1.5, 15000);
  }
  return { state: "PENDING_SCAN", usable: false, reason: "SCAN_PENDING" }; // still waiting: tell the user, keep the id
}
```

What to show:

| State or code | Message (Spanish) | Action offered |
|---|---|---|
| uploading | Subiendo el archivo... | Cancel (drops the intent and its key) |
| `PENDING_SCAN` | Revisando el archivo. Puedes seguir llenando el formulario. | none; keep polling |
| `CLEAN` | Archivo listo. | none |
| `SCAN_REVIEW_REQUIRED` | La revisión tarda más de lo normal. Te avisaremos; no se puede usar todavía. | Keep the form open or save as draft; do not allow confirm |
| `MALICIOUS` | El archivo no pasó la revisión de seguridad y fue eliminado. | Pick another file |
| `REJECTED` (`ENCRYPTED_ARCHIVE`) | No se aceptan archivos con contraseña. | Upload again without a password |
| `UPLOAD_FAILED` | La carga no terminó. | Upload again (new key) |
| network error during upload | Se perdió la conexión. Reintentando... | Retry with the **same** key; the service never duplicates |
| `UPLOADS_DISABLED` (503) | Las cargas están pausadas por mantenimiento. | Try later; existing files still work |
| `STORAGE_UNAVAILABLE` (503), `STORAGE_ERROR` (500) | Intenta de nuevo en unos minutos. | Retry button |
| `FILE_TOO_LARGE` / `EXTENSION_NOT_ALLOWED` / `EMPTY_FILE` / `INVALID_ARCHIVE` | Use the catalogue text (it carries the limit or extension) | Pick another file; check on the client first so the user rarely sees these |
| 401 `AUTH_*` | Tu sesión venció. | Log in again |

Rules for the form: the **confirm button is enabled only when every attached file is `CLEAN`** (a convenience; the backend check
is the real rule). A user may keep working while files are being checked. Show a count ("2 de 3 archivos listos").

A short usability check with 2 or 3 Presupuestos users belongs here before the pilot (backlog, story 18).

## Backend (story 17)

```
on "confirm budget" request (user token T, tenant X, file_ids [a, b, c]):
    r = POST {BASE}/api/v1/files/verify   headers: Authorization: Bearer T, x-tenant-id: X   body: {"file_ids": [a, b, c]}
    if r fails or times out:            respond 503 "no se pudo verificar los archivos, intenta de nuevo"   # never assume OK
    if not r.all_usable:                respond 409 with r.files (state and reason per file); confirm nothing
    save the budget with the file_ids   # only now
```

- Send the user's own token; this service decides access by that user. Processes without a user are out of the first delivery.
- Store only `file_id` with the record. Never store paths, URLs or file names from this service; downloads go through
  `GET /api/v1/files/{file_id}/download` with the user's token, every time.
- Up to 100 ids per verify call; split larger lists.
- Treat `STORAGE_UNAVAILABLE` inside `verify` (`usable: false`, state `CLEAN`) as "try again", not as a blocked file.
- Mapping from the old semaphore: green = `CLEAN`; yellow = `UPLOADING`, `PENDING_SCAN`, `SCAN_REVIEW_REQUIRED`; red = `MALICIOUS`,
  `REJECTED`, `UPLOAD_FAILED`. The old HTTP 400 is kept only where a legacy dependency is confirmed; the owner of Presupuestos says where.

## Test list for the Presupuestos side

- Confirm with all files clean: confirmed. With one pending: nothing confirmed, message shown.
- Confirm when the file service is down: not confirmed, retry message.
- Upload with a dropped connection: the retry reuses the key and shows one file.
- Another company's `file_id` pasted into a request: treated as not found.
- Flag off: old flow, byte for byte.
- Flag on for the group and off for everyone else, side by side with a module still on the old flow.

## What the Presupuestos team needs to tell us

Stack of the frontend and backend, where the old upload and scan call live, who the Presupuestos owner is, and which roles
(user, admin, approver) open each other's files. With those, stories 17 and 18 become real pull requests in their repository.
