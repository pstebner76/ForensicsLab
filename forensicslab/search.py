"""Keyword search over a raw image or a folder of files.

The input is opened read-only and read in chunks. A short overlap is kept
so a hit that starts at the end of one chunk is still found. The image is
never loaded whole.

By default the search looks for ASCII/UTF-8 bytes and UTF-16LE, and it
folds ASCII letters so ``Secret`` matches ``secret``. ``--utf16be`` adds
UTF-16BE. Case-insensitive matching folds ASCII letters only.

``--regex`` treats each keyword as a byte-level regular expression. Regex
mode is ASCII only: the pattern is compiled as bytes, and a match longer
than the overlap can be missed if it straddles a chunk boundary. Literal
search does not have that limit, because the overlap is the keyword length.
"""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path

from forensicslab.evidence import EvidenceReader, UsageError, read_error_message
from forensicslab.output import portable_text

SEARCH_FIELDS = (
    "FullPath",
    "FileName",
    "Size",
    "Keyword",
    "Encoding",
    "Offset",
    "OffsetHex",
    "Sector",
    "Preview",
)

DEFAULT_SECTOR_SIZE = 512
PREVIEW_RADIUS = 16
REGEX_OVERLAP = 65536


def load_keywords(keywords: list[str], keywords_file: str | None) -> tuple[list[str], Path | None]:
    """Return the keyword list and the keywords-file path, if one was given."""

    loaded = [keyword for keyword in keywords if keyword]
    path = None
    if keywords_file:
        path = Path(keywords_file).expanduser()
        try:
            info = path.lstat()
        except FileNotFoundError:
            raise UsageError(f"No such keywords file: {path}") from None
        if stat.S_ISLNK(info.st_mode):
            raise UsageError(f"Refusing to follow symlink: {path}")
        if not stat.S_ISREG(info.st_mode):
            raise UsageError(f"Not a regular file: {path}")
        try:
            text = path.read_text(encoding="utf-8-sig")
        except OSError:
            raise
        except UnicodeError as exc:
            raise UsageError(f"Cannot read keywords file {path}: {exc}") from None
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            loaded.append(stripped)
        path = path.resolve()
    # Keep the first spelling of a repeated keyword.
    unique: list[str] = []
    seen: set[str] = set()
    for keyword in loaded:
        if keyword not in seen:
            unique.append(keyword)
            seen.add(keyword)
    if not unique:
        raise UsageError("Provide at least one keyword with -k or --keywords-file.")
    return unique, path


def search_paths(
    paths: list[Path],
    reader: EvidenceReader,
    keywords: list[str],
    *,
    encodings: list[str],
    case_sensitive: bool,
    regex: bool,
    sector_size: int,
) -> tuple[list[dict[str, object]], list[str]]:
    """Search each path and return hit rows plus read errors."""

    validate_search(keywords, encodings, case_sensitive, regex, sector_size)
    rows: list[dict[str, object]] = []
    errors: list[str] = []
    for path in paths:
        try:
            rows.extend(
                search_file(
                    path,
                    reader,
                    keywords,
                    encodings=encodings,
                    case_sensitive=case_sensitive,
                    regex=regex,
                    sector_size=sector_size,
                )
            )
        except OSError as exc:
            errors.append(read_error_message(path, exc))
        except re.error as exc:
            raise UsageError(f"Invalid regex {exc}") from None
    rows.sort(key=lambda row: (str(row["FullPath"]), int(row["Offset"]), str(row["Keyword"])))
    return rows, errors


def search_file(
    path: Path,
    reader: EvidenceReader,
    keywords: list[str],
    *,
    encodings: list[str],
    case_sensitive: bool,
    regex: bool,
    sector_size: int,
) -> list[dict[str, object]]:
    """Search one file. Only a chunk plus overlap is held in memory."""

    needles = _build_needles(keywords, encodings, case_sensitive, regex)
    overlap = REGEX_OVERLAP if regex else max((len(needle.pattern) for needle in needles), default=1)
    overlap = max(1, overlap)
    handle = reader.open_handle(path)
    size = os.fstat(handle.fileno()).st_size
    rows: list[dict[str, object]] = []
    try:
        position = 0
        scanned_until = 0
        carry = b""
        while True:
            chunk = handle.read(reader.chunk_size)
            window = carry + chunk
            base = position - len(carry)
            limit = len(window) if not chunk else max(0, len(window) - overlap + 1)
            at_eof = base + len(window) >= size
            for needle in needles:
                for start in needle.find(window, case_sensitive, base=base, at_eof=at_eof):
                    absolute = base + start
                    if absolute < scanned_until or start >= limit:
                        continue
                    rows.append(
                        _hit_row(
                            handle,
                            path,
                            size,
                            needle,
                            absolute,
                            sector_size,
                        )
                    )
            scanned_until = base + limit
            if not chunk:
                break
            carry = window[-(overlap - 1):] if overlap > 1 else b""
            position += len(chunk)
    finally:
        handle.close()
    return rows


def search_summary(rows: list[dict[str, object]]) -> str:
    """Count hits per keyword and encoding."""

    counts: dict[tuple[str, str], int] = {}
    for row in rows:
        key = (str(row["Keyword"]), str(row["Encoding"]))
        counts[key] = counts.get(key, 0) + 1
    lines = [f"Hits: {len(rows)}"]
    for keyword, encoding in sorted(counts):
        safe_keyword = portable_text(keyword)
        safe_encoding = portable_text(encoding)
        lines.append(f"{safe_keyword} [{safe_encoding}]: {counts[(keyword, encoding)]}")
    return "\n".join(lines)


class _Needle:
    """One keyword encoded for one encoding, or one regex."""

    def __init__(
        self,
        keyword: str,
        encoding: str,
        pattern: bytes,
        regex: re.Pattern[bytes] | None,
        anchor_start: bool = False,
        anchor_end: bool = False,
    ) -> None:
        self.keyword = keyword
        self.encoding = encoding
        self.pattern = pattern
        self.regex = regex
        self.anchor_start = anchor_start
        self.anchor_end = anchor_end

    def find(
        self,
        window: bytes,
        case_sensitive: bool,
        *,
        base: int = 0,
        at_eof: bool = True,
    ) -> list[int]:
        if self.regex is not None:
            hits: list[int] = []
            for match in self.regex.finditer(window):
                # ``^`` and ``$`` see the window, not the file. A match that
                # depends on an internal window edge is not a file-edge hit.
                if self.anchor_start and base != 0 and match.start() == 0:
                    continue
                if self.anchor_end and not at_eof and _touches_window_end(window, match.end()):
                    continue
                hits.append(match.start())
            return hits
        if self.encoding == "utf-8":
            haystack = window if case_sensitive else _ascii_fold(window)
            needle = self.pattern if case_sensitive else _ascii_fold(self.pattern)
            return _find_all(haystack, needle)
        return _find_utf16(window, self.pattern, self.encoding, case_sensitive)


def _build_needles(
    keywords: list[str],
    encodings: list[str],
    case_sensitive: bool,
    regex: bool,
) -> list[_Needle]:
    needles: list[_Needle] = []
    for keyword in keywords:
        if regex:
            try:
                pattern = keyword.encode("ascii")
            except UnicodeEncodeError:
                raise UsageError(f"Regex keywords must be ASCII: {keyword}") from None
            flags = re.ASCII
            if not case_sensitive:
                flags |= re.IGNORECASE
            try:
                compiled = re.compile(pattern, flags)
            except re.error as exc:
                raise UsageError(f"Invalid regex: {exc}") from None
            anchor_start, anchor_end = _regex_anchors(pattern)
            needles.append(
                _Needle(keyword, "regex", pattern, compiled, anchor_start, anchor_end)
            )
            continue
        for encoding in encodings:
            if encoding == "utf-8":
                pattern = keyword.encode("utf-8")
            else:
                pattern = keyword.encode(encoding)
            if not pattern:
                raise UsageError("A keyword cannot be empty.")
            needles.append(_Needle(keyword, encoding, pattern, None))
    return needles


def _find_all(haystack: bytes, needle: bytes) -> list[int]:
    hits: list[int] = []
    start = 0
    while True:
        index = haystack.find(needle, start)
        if index == -1:
            return hits
        hits.append(index)
        start = index + 1


def validate_search(
    keywords: list[str],
    encodings: list[str],
    case_sensitive: bool,
    regex: bool,
    sector_size: int,
) -> None:
    """Reject a bad sector size or regex before any file is scanned."""

    if sector_size <= 0:
        raise UsageError("--sector-size must be a positive number of bytes.")
    _build_needles(keywords, encodings, case_sensitive, regex)


def _find_utf16(window: bytes, needle: bytes, encoding: str, case_sensitive: bool) -> list[int]:
    hits: list[int] = []
    last = len(window) - len(needle)
    folded_needle = needle if case_sensitive else _fold_utf16(needle, encoding)
    for index in range(0, last + 1):
        if _utf16_matches(window, index, folded_needle, encoding, case_sensitive):
            hits.append(index)
    return hits


def _utf16_matches(
    window: bytes,
    index: int,
    needle: bytes,
    encoding: str,
    case_sensitive: bool,
) -> bool:
    for offset in range(0, len(needle), 2):
        first = window[index + offset]
        second = window[index + offset + 1]
        if not case_sensitive:
            if encoding == "utf-16le" and second == 0 and 65 <= first <= 90:
                first += 32
            elif encoding == "utf-16be" and first == 0 and 65 <= second <= 90:
                second += 32
        if first != needle[offset] or second != needle[offset + 1]:
            return False
    return True


def _touches_window_end(window: bytes, end: int) -> bool:
    if end == len(window):
        return True
    return bool(window.endswith(b"\n") and end == len(window) - 1)


def _regex_anchors(pattern: bytes) -> tuple[bool, bool]:
    """Return whether every top-level branch is anchored at the start or end.

    A ``^`` or ``$`` inside a character class is a literal. A pattern such as
    ``secret|^other`` can still match away from the file start, so the start
    guard applies only when every branch is start-anchored.
    """

    branches = _top_level_branches(pattern)
    start = all(_branch_anchor(branch)[0] for branch in branches)
    end = all(_branch_anchor(branch)[1] for branch in branches)
    return start, end


def _top_level_branches(pattern: bytes) -> list[bytes]:
    branches: list[bytes] = []
    current = bytearray()
    index = 0
    depth = 0
    in_class = False
    while index < len(pattern):
        byte = pattern[index]
        if byte == 0x5C and index + 1 < len(pattern):
            current.extend(pattern[index:index + 2])
            index += 2
            continue
        if in_class:
            current.append(byte)
            if byte == ord("]"):
                in_class = False
            index += 1
            continue
        if byte == ord("["):
            in_class = True
            current.append(byte)
        elif byte == ord("("):
            depth += 1
            current.append(byte)
        elif byte == ord(")") and depth:
            depth -= 1
            current.append(byte)
        elif byte == ord("|") and depth == 0:
            branches.append(bytes(current))
            current = bytearray()
        else:
            current.append(byte)
        index += 1
    branches.append(bytes(current))
    return branches


def _branch_anchor(branch: bytes) -> tuple[bool, bool]:
    start = branch.startswith(b"^") or branch.startswith(b"\\A")
    end = branch.endswith(b"$") or branch.endswith(b"\\Z") or branch.endswith(b"\\z")
    if branch.endswith(b"\\$"):
        end = False
    return start, end


def _ascii_fold(data: bytes) -> bytes:
    return bytes(byte + 32 if 65 <= byte <= 90 else byte for byte in data)


def _fold_utf16(data: bytes, encoding: str) -> bytes:
    folded = bytearray(data)
    if encoding == "utf-16le":
        for index in range(0, len(folded) - 1, 2):
            if folded[index + 1] == 0 and 65 <= folded[index] <= 90:
                folded[index] += 32
    else:
        for index in range(0, len(folded) - 1, 2):
            if folded[index] == 0 and 65 <= folded[index + 1] <= 90:
                folded[index + 1] += 32
    return bytes(folded)


def _hit_row(handle, path: Path, size: int, needle: _Needle, offset: int, sector_size: int) -> dict[str, object]:
    preview_start = max(0, offset - PREVIEW_RADIUS)
    current = handle.tell()
    handle.seek(preview_start)
    preview_bytes = handle.read(PREVIEW_RADIUS + len(needle.pattern) + PREVIEW_RADIUS)
    handle.seek(current)
    preview = portable_text(preview_bytes.decode("latin-1"))
    return {
        "FullPath": str(path),
        "FileName": path.name,
        "Size": size,
        "Keyword": needle.keyword,
        "Encoding": needle.encoding,
        "Offset": offset,
        "OffsetHex": f"0x{offset:08X}",
        "Sector": offset // sector_size,
        "Preview": preview,
    }
