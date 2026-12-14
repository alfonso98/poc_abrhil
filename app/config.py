"""POC settings. Everything can be overridden with environment variables."""

import os
from pathlib import Path

MB = 1024 * 1024


def _psycopg_url(url: str) -> str:
    """Railway (and most hosts) give "postgresql://" or "postgres://"; SQLAlchemy needs the psycopg driver name."""
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://") :]
    if url.startswith("postgresql://"):
        url = "postgresql+psycopg://" + url[len("postgresql://") :]
    return url


# PostgreSQL only. The service uses its own `file_service` schema.
DATABASE_URL = _psycopg_url(os.getenv("DATABASE_URL", "postgresql+psycopg://files:files@localhost:5432/files"))
# Migrations may run with a more privileged role than the API (story 03). Falls back to DATABASE_URL.
MIGRATION_DATABASE_URL = _psycopg_url(os.getenv("MIGRATION_DATABASE_URL", DATABASE_URL))
# Optional: after migrating, grant this role only what the API needs (no UPDATE or DELETE on audit_log).
APP_DB_ROLE = os.getenv("APP_DB_ROLE")
APP_DB_ROLE_PASSWORD = os.getenv("APP_DB_ROLE_PASSWORD")  # migrate job only: creates the role if it is missing
DB_SCHEMA = "file_service"

BLOB_ROOT = Path(os.getenv("BLOB_ROOT", "./data/blobs"))

# Limits (decision log Q6, Q12)
GENERAL_LIMIT = 50 * MB
PURPOSE_LIMITS = {
    "general": 50 * MB,
    "onboarding_image": 5 * MB,
    "onboarding_video": 100 * MB,
}
# Modules that may own a file. Required on upload (story 04): the owner module decides who may read it later.
MODULES = ("presupuestos", "cursos")
# Which purposes (and so which size limits) each module may use. Onboarding assets belong to Cursos.
MODULE_PURPOSES = {
    "presupuestos": ("general",),
    "cursos": ("general", "onboarding_image", "onboarding_video"),
}
_DOCUMENTS = {".pdf", ".txt", ".csv", ".xlsx", ".docx"}
_IMAGES = {".png", ".jpg", ".jpeg"}
_ARCHIVES = {".zip", ".7z", ".rar"}
# What each purpose accepts (story 09). Anything else is refused at upload. Nothing here is executable.
PURPOSE_EXTENSIONS = {
    "general": _DOCUMENTS | _IMAGES | _ARCHIVES,
    "onboarding_image": _IMAGES,
    "onboarding_video": {".mp4"},
}
# An extension in the middle of a name (report.exe.pdf) from this list gets the file refused: an executable posing as
# a document. The last extension is checked against PURPOSE_EXTENSIONS, which has none of these.
BLOCKED_INNER_EXTENSIONS = {
    ".exe", ".com", ".bat", ".cmd", ".scr", ".msi", ".dll", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".ps1",
    ".jar", ".sh", ".lnk", ".hta", ".cpl", ".reg", ".apk",
}  # fmt: skip
MAX_VERIFY_REFS = int(os.getenv("MAX_VERIFY_REFS", "100"))  # Q12, configurable
# How many files verify checks at the same time (each check is a storage call, and a scan log call when it is on)
VERIFY_WORKERS = int(os.getenv("VERIFY_WORKERS", "8"))

# Mock Defender timing (real values come from the Defender spike, Q5)
MOCK_SCAN_DELAY_SECONDS = float(os.getenv("MOCK_SCAN_DELAY_SECONDS", "8"))
# How long a file may stay PENDING_SCAN before it is blocked for review. Real verdicts arrived in 0-2 s in the spike.
SCAN_WAIT_SECONDS = float(os.getenv("SCAN_WAIT_SECONDS", "120"))
# Rollback switch (story 20): "false" refuses NEW uploads with 503. Status, verify, download and the reconcile job keep
# working, so every file already issued stays readable (when clean) and unapproved files stay blocked.
UPLOADS_ENABLED = os.getenv("UPLOADS_ENABLED", "true").strip().lower() not in ("false", "0", "no", "off")
RECONCILE_BATCH = int(os.getenv("RECONCILE_BATCH", "100"))  # files per list per run (story 14)
UPLOAD_TIMEOUT_SECONDS = float(os.getenv("UPLOAD_TIMEOUT_SECONDS", "3600"))  # US-05: 1 hour, then reconcile cleans up
# After this long an unfinished upload counts as dead and a retry with the same key restarts it (10 minutes).
UPLOAD_TRANSFER_TIMEOUT_SECONDS = float(os.getenv("UPLOAD_TRANSFER_TIMEOUT_SECONDS", "600"))
# Largest request body the API accepts on upload: the biggest purpose limit plus room for the multipart framing.
BODY_OVERHEAD = 1 * MB


# Environment and adapters. The fakes exist only for local and test runs (decision Q13).
ENVIRONMENT = os.getenv("ENVIRONMENT", "local")  # local | test | production
IDENTITY_ADAPTER = os.getenv("IDENTITY_ADAPTER", "jwt")  # jwt (simplified, story 05) | knox (not built yet)
IDENTITY_JWT_SECRET = os.getenv("IDENTITY_JWT_SECRET")  # from the secret store; at least 32 bytes
STORAGE_ADAPTER = os.getenv("STORAGE_ADAPTER", "fake")
SCAN_ADAPTER = os.getenv("SCAN_ADAPTER", "fake")

# Azure Blob (story 07). The account has no keys: the service signs in with its Workload Identity.
AZURE_STORAGE_ACCOUNT_URL = os.getenv("AZURE_STORAGE_ACCOUNT_URL")  # https://<account>.blob.core.windows.net
AZURE_STORAGE_CONTAINER = os.getenv("AZURE_STORAGE_CONTAINER", "quarantine")
# workload_identity (AKS) | default (developer login via az/VS Code) | emulator (Azurite only, refused in production)
AZURE_AUTH = os.getenv("AZURE_AUTH", "workload_identity")

# Scan log cross-check (story 10). A file becomes CLEAN only when Defender's own log agrees with the tag, for the
# same blob version. Real adapters need the workspace id; "off" is for local runs and is refused in production.
SCAN_CROSS_CHECK = os.getenv("SCAN_CROSS_CHECK", "on")  # on | off
SCAN_LOG_WORKSPACE_ID = os.getenv("SCAN_LOG_WORKSPACE_ID")  # workspace id (GUID), not the Azure resource id
SCAN_LOG_LOOKBACK_DAYS = int(os.getenv("SCAN_LOG_LOOKBACK_DAYS", "14"))  # the workspace keeps 90 days (infra)
