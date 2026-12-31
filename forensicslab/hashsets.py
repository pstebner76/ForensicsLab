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
    path: Path
    skipped: int
    skipped_lines: tuple[int, ...]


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

    hashes, skipped_lines = _parse_hash_set(text)
    if not hashes:
        raise UsageError(f"Hash set contains no MD5, SHA-1, or SHA-256 digests: {path}")
    resolved = path.resolve()
    return HashSet(
        name=str(resolved),
        kind=kind,
        hashes=hashes,
        path=resolved,
        skipped=len(skipped_lines),
        skipped_lines=tuple(skipped_lines[:5]),
    )


def _parse_hash_set(text: str) -> tuple[dict[str, str], list[int]]:
    raw_lines = text.splitlines()
    content_indexes = [
        index
        for index, line in enumerate(raw_lines, start=1)
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not content_indexes:
        return {}, []
    first = raw_lines[content_indexes[0] - 1]
    if _looks_like_csv(first):
        # Drop only the comment lines above the header. A later line that
        # starts with # can be a quoted CSV field, and removing it would
        # drop a real digest.
        header_line = content_indexes[0]
        kept = [raw_lines[header_line - 1]]
        kept.extend(_csv_data_lines(raw_lines[header_line:]))
        hashes, skipped = _parse_csv("\n".join(kept))
        # DictReader counts from the header. Shift back to the file's lines.
        shifted = [line + header_line - 1 for line in skipped]
        return hashes, shifted
    hashes: dict[str, str] = {}
    skipped: list[int] = []
    for index in content_indexes:
        token = raw_lines[index - 1].split()[0]
        classified = classify_hash(token)
        if classified is None:
            skipped.append(index)
            continue
        hash_type, digest = classified
        hashes[digest] = hash_type
    return hashes, skipped


def _looks_like_csv(header: str) -> bool:
    if "," not in header:
        return False
    columns = [column.strip().strip('"').lower() for column in header.split(",")]
    return any(column in _HEADER_NAMES for column in columns)


def _parse_csv(text: str) -> tuple[dict[str, str], list[int]]:
    reader = csv.DictReader(io.StringIO(text))
    if reader.fieldnames is None:
        return {}, []
    hash_columns = [
        name
        for name in reader.fieldnames
        if name is not None and name.strip().lower() in _HEADER_NAMES
    ]
    hashes: dict[str, str] = {}
    skipped: list[int] = []
    # Line 1 is the header after leading comments were removed.
    for line_number, row in enumerate(reader, start=2):
        found = False
        saw_value = False
        saw_bad = False
        pending: list[tuple[str, str]] = []
        for column in hash_columns:
            value = (row.get(column) or "").strip()
            if not value:
                continue
            saw_value = True
            classified = classify_hash(value)
            if classified is None:
                saw_bad = True
                continue
            pending.append(classified)
            found = True
        if saw_bad or (saw_value and not found):
            skipped.append(line_number)
            continue
        for hash_type, digest in pending:
            hashes[digest] = hash_type
    return hashes, skipped


def _csv_data_lines(lines: list[str]) -> list[str]:
    """Keep CSV data lines, including quoted fields that start with ``#``.

    A line whose first non-space character is ``#`` and that is not inside
    a quoted field is a comment, not a hash row.
    """

    kept: list[str] = []
    in_quotes = False
    for line in lines:
        if not in_quotes and line.lstrip().startswith("#"):
            continue
        kept.append(line)
        in_quotes = _quoted_line_continues(line, in_quotes)
    return kept


def _quoted_line_continues(line: str, in_quotes: bool) -> bool:
    index = 0
    while index < len(line):
        if line[index] == '"':
            if in_quotes and index + 1 < len(line) and line[index + 1] == '"':
                index += 2
                continue
            in_quotes = not in_quotes
        index += 1
    return in_quotes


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
