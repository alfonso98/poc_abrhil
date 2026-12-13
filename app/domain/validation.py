"""What a file must look like to be accepted at upload (story 09). Pure rules, no storage and no web framework.

Checks, in order: the name is made safe, its extension is on the list for the purpose, no executable hides inside a
double extension, the file is not empty, and archives are structurally sound and not password protected.

Password-protected archives: zip is checked here (the encryption flag is in the headers, readable without a password).
7z and rar cannot be judged reliably without parsing their encrypted headers, so they are accepted when the file
structure is sound and Defender for Storage reports them as unscannable (SAM259210) a few seconds later, which ends in
the final state REJECTED (story 10). This is the asynchronous rejection the plan describes for those two formats.
"""

import os
import re
import unicodedata
import zipfile
import zlib
from typing import BinaryIO

from app import config

from .errors import ApiError

# Invisible characters that make a name read differently from what it is (right-to-left override and friends)
_BIDI = dict.fromkeys(map(ord, "​‌‍‎‏‪‫‬‭‮⁦⁧⁨⁩﻿"))
_UNSAFE = re.compile(r"[^\w.\- ()]", re.UNICODE)
SEVENZIP_SIGNATURE = b"7z\xbc\xaf\x27\x1c"
RAR_SIGNATURES = (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")
MAX_NAME = 255


def sanitize_name(raw: str) -> str:
    """A display name that is safe to store, log and put in a header. Never used as a path."""
    name = raw.replace("\\", "/").rsplit("/", 1)[-1]  # no folders, whichever slash the client used
    name = unicodedata.normalize("NFC", name).translate(_BIDI)
    name = "".join(c for c in name if unicodedata.category(c)[0] != "C")  # control characters, including NUL
    name = _UNSAFE.sub("_", name)
    name = re.sub(r"\s+", " ", name).strip(" .")  # no leading or trailing dots and spaces
    stem, ext = os.path.splitext(name)
    if len(name) > MAX_NAME:
        stem = stem[: MAX_NAME - len(ext)]
        name = stem + ext
    return name or "file"


def extension_of(name: str) -> str:
    return os.path.splitext(name)[1].lower()


def check_extension(name: str, purpose: str) -> str:
    """Returns the extension when the name is allowed for this purpose, otherwise raises EXTENSION_NOT_ALLOWED."""
    ext = extension_of(name)
    if ext not in config.PURPOSE_EXTENSIONS[purpose]:
        raise ApiError("EXTENSION_NOT_ALLOWED", ext=ext or "(sin extensión)")
    inner = [p.lower() for p in name.split(".")[1:-1]]  # report.exe.pdf: an executable hiding behind a document
    for part in inner:
        if f".{part}" in config.BLOCKED_INNER_EXTENSIONS:
            raise ApiError("EXTENSION_NOT_ALLOWED", ext=f".{part}")
    return ext


def _check_zip(src: BinaryIO) -> None:
    try:
        with zipfile.ZipFile(src) as z:
            infos = z.infolist()
    except Exception:  # BadZipFile, truncated central directory, junk: all the same to the caller
        raise ApiError("INVALID_ARCHIVE") from None
    if any(i.flag_bits & 0x1 for i in infos):  # bit 0: the entry is encrypted (classic zip crypto and AES alike)
        raise ApiError("ENCRYPTED_ARCHIVE")


def _check_7z(src: BinaryIO) -> None:
    head = src.read(32)
    ok = len(head) == 32 and head.startswith(SEVENZIP_SIGNATURE)
    if not ok or zlib.crc32(head[12:32]) != int.from_bytes(head[8:12], "little"):  # the start header checks itself
        raise ApiError("INVALID_ARCHIVE")


def _check_rar(src: BinaryIO) -> None:
    if not src.read(8).startswith(RAR_SIGNATURES):
        raise ApiError("INVALID_ARCHIVE")


_ARCHIVE_CHECKS = {".zip": _check_zip, ".7z": _check_7z, ".rar": _check_rar}


def validate_upload(name: str, purpose: str, src: BinaryIO) -> str:
    """Run every upload-time check on the incoming file. Returns the extension. Leaves `src` at the start."""
    ext = check_extension(name, purpose)
    src.seek(0, os.SEEK_END)
    if src.tell() == 0:
        raise ApiError("EMPTY_FILE")
    src.seek(0)
    check = _ARCHIVE_CHECKS.get(ext)
    try:
        if check:
            check(src)
    finally:
        src.seek(0)
    return ext
