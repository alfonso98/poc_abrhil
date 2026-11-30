"""End-to-end smoke test against a running server: uv run python smoke_test.py
Start the server with MOCK_SCAN_DELAY_SECONDS=2 SCAN_WAIT_SECONDS=6 for a fast run."""
import io
import sys
import time
import uuid
import zipfile

import httpx

BASE = "http://127.0.0.1:8000/api/v1/files"
ANA = {"Authorization": "Bearer token-ana", "x-tenant-id": "acme"}
BETO = {"Authorization": "Bearer token-beto", "x-tenant-id": "acme"}
DANI = {"Authorization": "Bearer token-dani", "x-tenant-id": "acme"}
CARLA = {"Authorization": "Bearer token-carla", "x-tenant-id": "globex"}
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
c = httpx.Client(timeout=30)
fails = 0


def check(label, cond, extra=""):
    global fails
    print(("PASS " if cond else "FAIL ") + label + (f"  {extra}" if not cond else ""))
    fails += 0 if cond else 1


def upload(headers, name, data, key=None, purpose="general"):
    return c.post(BASE, headers={**headers, "Idempotency-Key": key or str(uuid.uuid4())},
                  files={"file": (name, data)}, data={"purpose": purpose})


# 1. upload returns 202 PENDING_SCAN
key = str(uuid.uuid4())
r = upload(ANA, "budget.pdf", b"hello budget", key)
check("upload -> 202 PENDING_SCAN", r.status_code == 202 and r.json()["state"] == "PENDING_SCAN", r.text)
fid = r.json()["file_id"]

# 2. idempotent retry
r2 = upload(ANA, "budget.pdf", b"hello budget", key)
check("same key -> same file_id", r2.status_code == 202 and r2.json()["file_id"] == fid, r2.text)
r3 = upload(ANA, "other.pdf", b"x", key)
check("same key, different upload -> 409", r3.status_code == 409, r3.text)

# 3. not usable before scan; download blocked
s = c.get(f"{BASE}/{fid}/status", headers=ANA).json()
check("status pending, not usable", s["state"] == "PENDING_SCAN" and not s["usable"], str(s))
check("download blocked while pending", c.get(f"{BASE}/{fid}/download", headers=ANA).status_code == 409)
v = c.post(f"{BASE}/verify", headers=ANA, json={"file_ids": [fid]}).json()
check("verify all_usable false while pending", v["all_usable"] is False, str(v))

# 4. EICAR, encrypted zip, bad extension, too large, stuck
r = upload(ANA, "eicar.com", EICAR)
eicar_id = r.json()["file_id"]
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("a.txt", "x")
raw = bytearray(buf.getvalue())
# set encryption flag (bit 0) in local + central headers to simulate a password-protected zip
for sig in (b"PK\x03\x04", b"PK\x01\x02"):
    i = raw.find(sig)
    off = 6 if sig == b"PK\x03\x04" else 8
    raw[i + off] |= 1
check("encrypted zip rejected", upload(ANA, "secret.zip", bytes(raw)).status_code == 422)
check("bad extension -> 415", upload(ANA, "run.exe", b"x").status_code == 415)
check("onboarding image over 5MB -> 413",
      upload(ANA, "big.png", b"0" * (5 * 1024 * 1024 + 1), purpose="onboarding_image").status_code == 413)
stuck_id = upload(ANA, "stuck.txt", b"never scanned").json()["file_id"]

# 5. access control
check("beto (approver) can see ana's file", c.get(f"{BASE}/{fid}/status", headers=BETO).status_code == 200)
check("carla (other tenant) -> 403 tenant mismatch",
      c.get(f"{BASE}/{fid}/status", headers={**CARLA, "x-tenant-id": "acme"}).status_code == 403)
check("carla in her own tenant -> 404", c.get(f"{BASE}/{fid}/status", headers=CARLA).status_code == 404)
check("dani (auditor, no open role) -> 404", c.get(f"{BASE}/{fid}/status", headers=DANI).status_code == 404)
check("bad token -> 401", c.get(f"{BASE}/{fid}/status", headers={"Authorization": "Bearer nope", "x-tenant-id": "acme"}).status_code == 401)

# 6. wait for scan
print("... waiting for mock scan")
time.sleep(3)
s = c.get(f"{BASE}/{fid}/status", headers=ANA).json()
check("clean after scan", s["state"] == "CLEAN" and s["usable"], str(s))
e = c.get(f"{BASE}/{eicar_id}/status", headers=ANA).json()
check("EICAR -> MALICIOUS, not usable", e["state"] == "MALICIOUS" and not e["usable"], str(e))
d = c.get(f"{BASE}/{fid}/download", headers=BETO)
check("approver downloads clean file", d.status_code == 200 and d.content == b"hello budget", d.text[:100])
v = c.post(f"{BASE}/verify", headers=ANA, json={"file_ids": [fid, eicar_id]}).json()
check("verify mixed -> all_usable false", v["all_usable"] is False and v["files"][0]["usable"], str(v))

# 7. stuck file becomes SCAN_REVIEW_REQUIRED after the wait
time.sleep(4)
st = c.get(f"{BASE}/{stuck_id}/status", headers=ANA).json()
check("no verdict past wait -> SCAN_REVIEW_REQUIRED", st["state"] == "SCAN_REVIEW_REQUIRED" and not st["usable"], str(st))

# 8. audit
a = c.get(f"{BASE}/{fid}/audit", headers=DANI).json()
actions = [x["action"] for x in a]
check("auditor sees UPLOAD, STATE_CHANGE, DOWNLOAD", {"UPLOAD", "STATE_CHANGE", "DOWNLOAD"} <= set(actions), str(actions))
check("uploader cannot read audit", c.get(f"{BASE}/{fid}/audit", headers=ANA).status_code == 403)

print("\nFAILED" if fails else "\nALL PASSED")
sys.exit(1 if fails else 0)
