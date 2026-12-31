"""Compare file hashes with known-good and known-bad hash sets.

A set can be:

- one hex digest per line
- an ``md5sum`` / ``sha1sum`` / ``sha256sum`` line, ``hash  filename``
- a CSV whose header has an MD5, SHA-1, or SHA-256 column, as NSRL
  exports do

The hash type comes from the digest length: 32 is MD5, 40 is SHA-1, 64 is
SHA-256. Comparison is case-insensitive. A match means the bytes match a
digest in that set. It does not say who wrote the file.

File hashing reuses :func:`forensicslab.hashing.hash_file`, so MD5, SHA-1,
and SHA-256 still come from one read.
"""

from __future__ import annotations

import csv
import io
import stat
from dataclasses import dataclass
from pathlib import Path

from forensicslab.evidence import EvidenceReader, UsageError, read_error_message
from forensicslab.hashing import hash_file

MATCH_FIELDS = (
    "FullPath",
    "FileName",
    "Size",
    "HashType",
    "Hash",
    "SetName",
    "SetKind",
)

_HASH_KINDS = {32: "MD5", 40: "SHA1", 64: "SHA256"}
_HEADER_NAMES = {
    "md5": "MD5",
    "sha1": "SHA1",
    "sha-1": "SHA1",
    "sha256": "SHA256",
    "sha-256": "SHA256",
}


@dataclass(frozen=True)
class HashSet:
    """Digests loaded from one file, labeled known-good or known-bad."""

    name: str
    kind: str
    hashes: dict[str, str]


def classify_hash(token: str) -> tuple[str, str] | None:
    """Return ``(hash type, lowercase digest)`` or ``None`` if this is not a digest."""

    text = token.strip().lower()
    kind = _HASH_KINDS.get(len(text))
    if kind is None:
        return None
    if any(char not in "0123456789abcdef" for char in text):
        return None
    return kind, text


def load_hash_set(path: Path, kind: str) -> HashSet:
    """Load one hash set. ``kind`` is ``known-good`` or ``known-bad``."""

    try:
        info = path.lstat()
    except FileNotFoundError:
        raise UsageError(f"No such hash set: {path}") from None
    if stat.S_ISLNK(info.st_mode):
        raise UsageError(f"Refusing to follow symlink: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise UsageError(f"Not a regular file: {path}")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError:
        raise
    except UnicodeError as exc:
        raise UsageError(f"Cannot read hash set {path}: {exc}") from None

    hashes = _parse_hash_set(text)
    if not hashes:
        raise UsageError(f"Hash set contains no MD5, SHA-1, or SHA-256 digests: {path}")
    return HashSet(name=path.name, kind=kind, hashes=hashes)


def _parse_hash_set(text: str) -> dict[str, str]:
    lines = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not lines:
        return {}
    if _looks_like_csv(lines[0]):
        return _parse_csv(text)
    hashes: dict[str, str] = {}
    for line in lines:
        token = line.split()[0]
        classified = classify_hash(token)
        if classified is None:
            continue
        hash_type, digest = classified
        hashes[digest] = hash_type
    return hashes


def _looks_like_csv(header: str) -> bool:
    if "," not in header:
        return False
    columns = [column.strip().strip('"').lower() for column in header.split(",")]
    return any(column in _HEADER_NAMES for column in columns)


def _parse_csv(text: str) -> dict[str, str]:
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        return {}
    hash_columns = [
        name
        for name in reader.fieldnames
        if name is not None and name.strip().lower() in _HEADER_NAMES
    ]
    hashes: dict[str, str] = {}
    for row in reader:
        for column in hash_columns:
            classified = classify_hash(row.get(column) or "")
            if classified is None:
                continue
            hash_type, digest = classified
            hashes[digest] = hash_type
    return hashes


def build_index(hash_sets: list[HashSet]) -> dict[str, list[tuple[str, str, str]]]:
    """Map each digest to the sets that contain it."""

    index: dict[str, list[tuple[str, str, str]]] = {}
    for hash_set in hash_sets:
        for digest, hash_type in hash_set.hashes.items():
            index.setdefault(digest, []).append((hash_set.name, hash_set.kind, hash_type))
    return index


def match_paths(
    paths: list[Path],
    reader: EvidenceReader,
    index: dict[str, list[tuple[str, str, str]]],
) -> tuple[list[dict[str, object]], list[str], int]:
    """Hash each file and return match rows, read errors, and files hashed.

    A file that matches two sets produces two rows. A file that matches
    nothing produces no row. The third value is how many files were hashed,
    including files with no match.
    """

    rows: list[dict[str, object]] = []
    errors: list[str] = []
    hashed = 0
    for path in paths:
        try:
            result = hash_file(path, reader)
        except OSError as exc:
            errors.append(read_error_message(path, exc))
            continue
        hashed += 1
        digests = (("MD5", result.md5), ("SHA1", result.sha1), ("SHA256", result.sha256))
        for hash_type, digest in digests:
            for set_name, set_kind, indexed_type in index.get(digest, []):
                if indexed_type != hash_type:
                    continue
                rows.append(
                    {
                        "FullPath": str(path),
                        "FileName": path.name,
                        "Size": result.size,
                        "HashType": hash_type,
                        "Hash": digest,
                        "SetName": set_name,
                        "SetKind": set_kind,
                    }
                )
    return rows, errors, hashed


def match_summary(rows: list[dict[str, object]], hashed: int) -> str:
    """Console summary. Known-bad hits are labeled so they stand out."""

    good = sum(1 for row in rows if row["SetKind"] == "known-good")
    bad = sum(1 for row in rows if row["SetKind"] == "known-bad")
    return (
        f"Files hashed: {hashed}\n"
        f"Known-good matches: {good}\n"
        f"KNOWN-BAD matches: {bad}"
    )
