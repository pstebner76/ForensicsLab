"""Sniff a file's type from its magic bytes and compare it with the extension.

``triage`` does not sniff file types. It only lists size and timestamps.
This module is the signature table those later tools can share, so a boot
sector parser does not need to copy these byte strings.

Only the first bytes are read. A mismatch means the name and the bytes
disagree. It does not mean the file is malicious. A ``.docx`` file is a
ZIP archive, so a ZIP signature with a ``.docx`` extension is a match.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from forensicslab.evidence import EvidenceReader, read_error_message

SIG_FIELDS = ("FullPath", "FileName", "Size", "Extension", "DetectedType", "Mismatch")

# Enough for the longest signature below, and for a RIFF form type at byte 8.
HEADER_SIZE = 32


@dataclass(frozen=True)
class Signature:
    """One magic-byte rule.

    ``extensions`` are the suffixes that are allowed to carry this type,
    without the dot and in lowercase. Office Open XML names are listed on
    the ZIP rule because those files are ZIP archives.
    """

    name: str
    magic: bytes
    extensions: frozenset[str]
    offset: int = 0


# ZIP-based Office files, including macro-enabled and template variants.
_ZIP_EXTENSIONS = frozenset({
    "zip", "docx", "docm", "dotx", "dotm", "xlsx", "xlsm", "xltx", "xltm",
    "pptx", "pptm", "potx", "potm", "ppsx", "ppsm", "odt", "ods", "odp",
    "jar", "apk", "epub", "xlsb",
})

# Longer or more specific rules come first. RIFF is handled separately
# because the type sits at byte 8, after the chunk size.
SIGNATURES = (
    Signature("PNG", b"\x89PNG\r\n\x1a\n", frozenset({"png"})),
    Signature("JPEG", b"\xff\xd8\xff", frozenset({"jpg", "jpeg", "jpe", "jfif"})),
    Signature("GIF", b"GIF87a", frozenset({"gif"})),
    Signature("GIF", b"GIF89a", frozenset({"gif"})),
    Signature("PDF", b"%PDF", frozenset({"pdf"})),
    Signature("OLE2", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", frozenset({"doc", "xls", "ppt", "msg", "msi"})),
    Signature("ELF", b"\x7fELF", frozenset({"elf", "so", "o", "ko"})),
    Signature("SQLite", b"SQLite format 3\x00", frozenset({"sqlite", "sqlite3", "db"})),
    Signature("RAR", b"Rar!\x1a\x07\x01\x00", frozenset({"rar"})),
    Signature("RAR", b"Rar!\x1a\x07\x00", frozenset({"rar"})),
    Signature("7Z", b"7z\xbc\xaf\x27\x1c", frozenset({"7z"})),
    Signature("GZ", b"\x1f\x8b", frozenset({"gz", "tgz"})),
    Signature("BZ2", b"BZh", frozenset({"bz2", "tbz", "tbz2"})),
    Signature("XZ", b"\xfd7zXZ\x00", frozenset({"xz", "txz"})),
    Signature("ZIP", b"PK\x03\x04", _ZIP_EXTENSIONS),
    Signature("ZIP", b"PK\x05\x06", _ZIP_EXTENSIONS),
    Signature("ZIP", b"PK\x07\x08", _ZIP_EXTENSIONS),
    Signature("BMP", b"BM", frozenset({"bmp"})),
    Signature("TIFF", b"II*\x00", frozenset({"tif", "tiff"})),
    Signature("TIFF", b"MM\x00*", frozenset({"tif", "tiff"})),
    Signature("DOS", b"MZ", frozenset({"exe", "com"})),
)

PE_EXTENSIONS = frozenset({"exe", "dll", "sys", "scr", "ocx", "cpl", "drv"})
DOS_EXTENSIONS = frozenset({"exe", "com"})

RIFF_TYPES = {
    b"WEBP": ("WEBP", frozenset({"webp"})),
    b"WAVE": ("WAV", frozenset({"wav"})),
    b"AVI ": ("AVI", frozenset({"avi"})),
}

# Extensions that claim one of the types above. A ``.jpg`` whose bytes are
# not JPEG is a mismatch even when the bytes match no signature at all.
KNOWN_EXTENSIONS = frozenset(
    extension
    for signature in SIGNATURES
    for extension in signature.extensions
).union(*(extensions for _name, extensions in RIFF_TYPES.values())).union(PE_EXTENSIONS).union(DOS_EXTENSIONS)


def extension_of(path: Path) -> str:
    """Return the suffix without the dot, lowercased. Empty if there is none."""

    suffix = path.suffix
    if suffix.startswith("."):
        suffix = suffix[1:]
    return suffix.lower()


def sniff(header: bytes) -> tuple[str, frozenset[str]]:
    """Return ``(type name, allowed extensions)`` for a file header.

    ``unknown`` means no rule matched. The allowed-extension set is empty
    in that case.
    """

    if header.startswith(b"RIFF") and len(header) >= 12:
        named = RIFF_TYPES.get(header[8:12])
        if named is not None:
            return named
        return "RIFF", frozenset()
    for signature in SIGNATURES:
        end = signature.offset + len(signature.magic)
        if len(header) >= end and header[signature.offset:end] == signature.magic:
            return signature.name, signature.extensions
    return "unknown", frozenset()


def mismatch_for(extension: str, detected: str, allowed: frozenset[str]) -> str:
    """Return ``yes`` or ``no``.

    A detected type mismatches when the extension is missing or not in the
    allowed set. An unknown type mismatches when the extension claims a
    type this table knows, such as ``.jpg`` on a text file. An unknown
    type with an extension this table does not know is not a mismatch:
    there is nothing to compare.
    """

    if detected != "unknown":
        return "no" if extension in allowed else "yes"
    if extension in KNOWN_EXTENSIONS:
        return "yes"
    return "no"


def read_header(path: Path, reader: EvidenceReader) -> bytes:
    """Read at most ``HEADER_SIZE`` bytes. The rest of the file is not read."""

    header = b""
    for chunk in reader.chunks(path):
        header += chunk
        if len(header) >= HEADER_SIZE:
            break
    return header[:HEADER_SIZE]


def classify_mz(path: Path, reader: EvidenceReader) -> tuple[str, frozenset[str]]:
    """Return PE or DOS for a file that starts with ``MZ``.

    A Windows PE file stores the offset of ``PE\\0\\0`` at byte 0x3C. An
    ``MZ`` file without that signature is reported as DOS. ``.exe`` is
    accepted for both. ``.com`` is accepted for DOS only.
    """

    prefix = _read_prefix(path, reader, 64)
    if len(prefix) < 64:
        return "DOS", DOS_EXTENSIONS
    pe_offset = int.from_bytes(prefix[0x3C:0x40], "little")
    if pe_offset < 0x40:
        return "DOS", DOS_EXTENSIONS
    # Read only the four signature bytes. A PE header can sit past 1 MiB,
    # and reading the whole prefix up to that offset is unnecessary.
    handle = reader.open_handle(path)
    try:
        handle.seek(pe_offset)
        signature = handle.read(4)
    finally:
        handle.close()
    if signature == b"PE\0\0":
        return "PE", PE_EXTENSIONS
    return "DOS", DOS_EXTENSIONS


def _read_prefix(path: Path, reader: EvidenceReader, size: int) -> bytes:
    data = b""
    for chunk in reader.chunks(path):
        data += chunk
        if len(data) >= size:
            break
    return data[:size]


def sig_file(path: Path, reader: EvidenceReader) -> dict[str, object]:
    """Build one signature row for a regular file."""

    header = read_header(path, reader)
    if header.startswith(b"MZ"):
        detected, allowed = classify_mz(path, reader)
    else:
        detected, allowed = sniff(header)
    extension = extension_of(path)
    return {
        "FullPath": str(path),
        "FileName": path.name,
        "Size": path.lstat().st_size,
        "Extension": extension,
        "DetectedType": detected,
        "Mismatch": mismatch_for(extension, detected, allowed),
    }


def sig_paths(
    paths: list[Path], reader: EvidenceReader
) -> tuple[list[dict[str, object]], list[str]]:
    """Sniff each path. A path that cannot be read is an error, not a row."""

    rows: list[dict[str, object]] = []
    errors: list[str] = []
    for path in paths:
        try:
            rows.append(sig_file(path, reader))
        except OSError as exc:
            errors.append(read_error_message(path, exc))
    return rows, errors


def sig_summary(rows: list[dict[str, object]]) -> str:
    """One console summary. The CSV stays one row per file."""

    mismatches = sum(1 for row in rows if row["Mismatch"] == "yes")
    unknown = sum(1 for row in rows if row["DetectedType"] == "unknown")
    return (
        f"Files checked: {len(rows)}\n"
        f"Mismatches: {mismatches}\n"
        f"Unknown type: {unknown}"
    )
