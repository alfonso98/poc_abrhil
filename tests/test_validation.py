"""File validation and encrypted archives (story 09)."""

import io
import uuid
import zipfile
from pathlib import Path

import py7zr
import pytest
import pyzipper  # type: ignore[import-untyped]
from fastapi.testclient import TestClient

from app import config
from app.domain.errors import ApiError
from app.domain.validation import sanitize_name, validate_upload

from .helpers import ANA, encrypted_zip, upload


# ------------------------------------------------------------------------------------------------ fixtures
def good_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "hello " * 100)
        z.writestr("folder/b.txt", "world")
    return buf.getvalue()


def nested_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("inner.zip", good_zip())
    return buf.getvalue()


def aes_zip() -> bytes:
    """A real password-protected zip (AES), as Windows tools and 7-Zip produce."""
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"secret")
        z.writestr("a.txt", "hello")
    return buf.getvalue()


def seven_zip(tmp_path: Path, password: str | None = None, hide_names: bool = False) -> bytes:
    path = tmp_path / f"{uuid.uuid4()}.7z"
    with py7zr.SevenZipFile(path, "w", password=password, header_encryption=hide_names) as z:
        z.writestr("hello " * 50, "a.txt")
    return path.read_bytes()


def rar_signature_only(version: int) -> bytes:
    """Only the signature of a real rar: the rar tool is proprietary and not available here."""
    head = b"Rar!\x1a\x07\x00" if version == 4 else b"Rar!\x1a\x07\x01\x00"
    return head + b"\x00" * 64


def corrupt_zip() -> bytes:
    return good_zip()[:-40]  # the end-of-archive record is cut off


def check(name: str, data: bytes, purpose: str = "general") -> str:
    return validate_upload(name, purpose, io.BytesIO(data))


def code_of(name: str, data: bytes, purpose: str = "general") -> str:
    with pytest.raises(ApiError) as exc:
        check(name, data, purpose)
    return exc.value.code


# ------------------------------------------------------------------------------------------------ names
@pytest.mark.parametrize(
    ("raw", "clean"),
    [
        ("budget.pdf", "budget.pdf"),
        ("../../etc/passwd.pdf", "passwd.pdf"),
        ("..\\..\\windows\\budget.pdf", "budget.pdf"),
        ("C:\\Users\\ana\\Presupuesto año 2026.pdf", "Presupuesto año 2026.pdf"),
        ("  .hidden.pdf ", "hidden.pdf"),
        ("budget.pdf\x00.exe", "budget.pdf.exe"),
        ("inv\u202eoice.pdf", "invoice.pdf"),
        ("a<b>:c|d?.pdf", "a_b__c_d_.pdf"),
        ("report\r\nX-Injected: 1.pdf", "reportX-Injected_ 1.pdf"),
        ("", "file"),
        ("////", "file"),
        ("...", "file"),
    ],
)
def test_names_are_made_safe(raw: str, clean: str) -> None:
    assert sanitize_name(raw) == clean


def test_a_very_long_name_is_cut_but_keeps_its_extension() -> None:
    name = sanitize_name("x" * 400 + ".pdf")
    assert len(name) == 255 and name.endswith(".pdf")


# ------------------------------------------------------------------------------------------------ extensions
def test_each_purpose_has_its_own_list() -> None:
    assert check("a.pdf", b"x") == ".pdf"
    assert check("a.png", b"x", "onboarding_image") == ".png"
    assert check("a.mp4", b"x", "onboarding_video") == ".mp4"
    assert code_of("a.pdf", b"x", "onboarding_image") == "EXTENSION_NOT_ALLOWED"
    assert code_of("a.png", b"x", "onboarding_video") == "EXTENSION_NOT_ALLOWED"
    assert code_of("a.mp4", b"x") == "EXTENSION_NOT_ALLOWED"  # video only for onboarding videos


@pytest.mark.parametrize(
    "name",
    ["a.exe", "a.com", "a.bat", "a.js", "a.ps1", "a.html", "a.svg", "a.dll", "noextension", ".pdf", "a.", "a.PDF.exe"],
)
def test_dangerous_or_missing_extensions_are_refused(name: str) -> None:
    assert code_of(name, b"x") == "EXTENSION_NOT_ALLOWED"


@pytest.mark.parametrize("name", ["report.exe.pdf", "invoice.js.zip", "x.ps1.docx", "a.COM.png", "a.vbs.txt"])
def test_an_executable_hiding_in_a_double_extension_is_refused(name: str) -> None:
    assert code_of(name, good_zip() if name.endswith(".zip") else b"x") == "EXTENSION_NOT_ALLOWED"


@pytest.mark.parametrize("name", ["budget.2026.final.pdf", "v1.2.csv", "informe.final.docx", "a.b.c.png"])
def test_harmless_inner_dots_are_fine(name: str) -> None:
    assert check(name, b"x")


def test_no_executable_is_on_any_allowlist() -> None:
    allowed = set().union(*config.PURPOSE_EXTENSIONS.values())
    assert not allowed & config.BLOCKED_INNER_EXTENSIONS
    assert ".com" not in allowed


def test_empty_files_are_refused() -> None:
    assert code_of("a.pdf", b"") == "EMPTY_FILE"


# ------------------------------------------------------------------------------------------------ archives
def test_good_archives_are_accepted(tmp_path: Path) -> None:
    assert check("a.zip", good_zip()) == ".zip"
    assert check("a.zip", nested_zip())
    assert check("a.7z", seven_zip(tmp_path))
    assert check("a.rar", rar_signature_only(4)) and check("a.rar", rar_signature_only(5))


def test_encrypted_zips_are_refused_whichever_way_they_were_made() -> None:
    assert code_of("a.zip", encrypted_zip()) == "ENCRYPTED_ARCHIVE"  # flag set in the headers (classic zip crypto)
    assert code_of("a.zip", aes_zip()) == "ENCRYPTED_ARCHIVE"  # real AES encryption


def test_corrupt_or_fake_archives_are_refused_not_accepted_as_before() -> None:
    assert code_of("a.zip", corrupt_zip()) == "INVALID_ARCHIVE"
    assert code_of("a.zip", b"PK\x03\x04 and then nothing useful") == "INVALID_ARCHIVE"
    assert code_of("a.zip", b"this is just text") == "INVALID_ARCHIVE"
    assert code_of("a.7z", b"this is just text") == "INVALID_ARCHIVE"
    assert code_of("a.rar", b"this is just text") == "INVALID_ARCHIVE"


def test_a_damaged_7z_is_refused(tmp_path: Path) -> None:
    data = bytearray(seven_zip(tmp_path))
    assert code_of("a.7z", bytes(data[:20])) == "INVALID_ARCHIVE"  # truncated start header
    data[15] ^= 0xFF  # flip a byte inside the start header: its own CRC no longer matches
    assert code_of("a.7z", bytes(data)) == "INVALID_ARCHIVE"


def test_password_protected_7z_is_accepted_here_and_left_to_defender(tmp_path: Path) -> None:
    """7z and rar encryption cannot be judged reliably at upload: Defender reports them as unscannable and the
    service ends them in REJECTED (story 10). With or without hidden file names (-mhe) the result here is the same."""
    assert check("a.7z", seven_zip(tmp_path, password="secret"))
    assert check("a.7z", seven_zip(tmp_path, password="secret", hide_names=True))


def test_the_archive_check_does_not_use_the_file_name_alone() -> None:
    assert code_of("renamed.zip", b"%PDF-1.4 not a zip at all") == "INVALID_ARCHIVE"
    assert check("renamed.pdf", good_zip()) == ".pdf"  # content-type sniffing for non-archives is Defender's job


def test_validation_leaves_the_file_ready_to_be_read() -> None:
    buf = io.BytesIO(good_zip())
    validate_upload("a.zip", "general", buf)
    assert buf.tell() == 0


# ------------------------------------------------------------------------------------------------ through the API
def test_refused_files_leave_no_row_and_no_blob(client: TestClient) -> None:
    bad = {
        "corrupt.zip": (corrupt_zip(), "INVALID_ARCHIVE"),
        "secret.zip": (aes_zip(), "ENCRYPTED_ARCHIVE"),
        "empty.pdf": (b"", "EMPTY_FILE"),
        "report.exe.pdf": (b"x", "EXTENSION_NOT_ALLOWED"),
    }
    blobs_before = (
        {p.name for p in (config.BLOB_ROOT / "acme").glob("*")} if (config.BLOB_ROOT / "acme").exists() else set()
    )
    for name, (data, code) in bad.items():
        key = str(uuid.uuid4())
        r = upload(client, ANA, name, data, key)
        assert r.status_code in (415, 422) and r.json()["error"]["code"] == code, (name, r.text)
    blobs_after = (
        {p.name for p in (config.BLOB_ROOT / "acme").glob("*")} if (config.BLOB_ROOT / "acme").exists() else set()
    )
    assert blobs_after == blobs_before


def test_a_name_with_a_path_is_stored_as_a_plain_name(client: TestClient) -> None:
    r = upload(client, ANA, "../../etc/budget.pdf", b"x")
    assert r.status_code == 202
    from sqlalchemy import select

    from app.db import SessionLocal
    from app.domain.models import FileRecord

    with SessionLocal() as db:
        rec = db.scalar(select(FileRecord).where(FileRecord.id == r.json()["file_id"]))
        assert rec is not None and rec.original_name == "budget.pdf" and ".." not in rec.blob_path
