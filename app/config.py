"""POC settings. Everything can be overridden with environment variables."""

import os
from pathlib import Path

MB = 1024 * 1024

# SQLite by default so the demo runs with zero setup.
# For PostgreSQL: DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/files
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./data/file_service.db")
# Railway (and most hosts) give "postgresql://" or "postgres://"; SQLAlchemy needs the psycopg driver name.
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = "postgresql://" + DATABASE_URL[len("postgres://") :]
if DATABASE_URL.startswith("postgresql://"):
    DATABASE_URL = "postgresql+psycopg://" + DATABASE_URL[len("postgresql://") :]
IS_POSTGRES = DATABASE_URL.startswith("postgresql")
DB_SCHEMA = "file_service" if IS_POSTGRES else None  # plan: `file_service` schema

BLOB_ROOT = Path(os.getenv("BLOB_ROOT", "./data/blobs"))

# Limits (decision log Q6, Q12)
GENERAL_LIMIT = 50 * MB
PURPOSE_LIMITS = {
    "general": 50 * MB,
    "onboarding_image": 5 * MB,
    "onboarding_video": 100 * MB,
}
ALLOWED_EXTENSIONS = {
    ".pdf",
    ".png",
    ".jpg",
    ".jpeg",
    ".txt",
    ".csv",
    ".xlsx",
    ".docx",
    ".mp4",
    ".zip",
    ".7z",
    ".rar",
    ".com",  # .com only so the EICAR demo file is uploadable
}
MAX_VERIFY_REFS = int(os.getenv("MAX_VERIFY_REFS", "100"))  # Q12, configurable

# Mock Defender timing (real values come from the Defender spike, Q5)
MOCK_SCAN_DELAY_SECONDS = float(os.getenv("MOCK_SCAN_DELAY_SECONDS", "8"))
SCAN_WAIT_SECONDS = float(os.getenv("SCAN_WAIT_SECONDS", "60"))  # design says 10 min; Q5 says shorter
UPLOAD_TIMEOUT_SECONDS = float(os.getenv("UPLOAD_TIMEOUT_SECONDS", "3600"))  # US-05: 1 hour

# Roles allowed to open another user's file. OPEN QUESTION (Q2, Q3): placeholder list.
ROLES_CAN_OPEN_OTHERS = set(os.getenv("ROLES_CAN_OPEN_OTHERS", "approver,manager").split(","))
ROLES_CAN_READ_AUDIT = {"auditor"}

# Environment and adapters. The fakes exist only for local and test runs (decision Q13).
ENVIRONMENT = os.getenv("ENVIRONMENT", "local")  # local | test | production
IDENTITY_ADAPTER = os.getenv("IDENTITY_ADAPTER", "fake")
STORAGE_ADAPTER = os.getenv("STORAGE_ADAPTER", "fake")
SCAN_ADAPTER = os.getenv("SCAN_ADAPTER", "fake")
