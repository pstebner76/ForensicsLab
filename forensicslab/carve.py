"""Carve files out of a raw image by header and footer.

The input is opened read-only and scanned in chunks. A short overlap is
kept so a signature that starts at the end of one chunk is still found.
The image is never loaded whole, so a multi-gigabyte dump stays within a
small, fixed buffer. Carved bytes are streamed to the output file and
hashed afterwards.

Headers come from the same signature table ``sig`` uses. Footers are
specific to carving:

- JPEG ends at the first ``FF D9`` after the header.
- PNG ends after the IEND chunk and its CRC.
- GIF ends at the first ``0x3B`` after the header. That byte can also
  appear inside image data, so a GIF carve can stop early.
- PDF ends at the last ``%%EOF`` inside the size cap.
- ZIP ends at the end-of-central-directory record.

If no footer is found before the size cap, or before the image ends, the
carve stops and ``Ended`` is ``size cap hit``. A carved file is a
candidate, not a verified document. Nested headers, such as a JPEG
thumbnail inside a JPEG, are skipped once the outer object is carved.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from forensicslab.evidence import CHUNK_SIZE, EvidenceReader, UsageError
from forensicslab.signatures import SIGNATURES

CARVE_FIELDS = (
    "OutputName",
    "Type",
    "StartOffset",
    "StartOffsetHex",
    "EndOffset",
    "EndOffsetHex",
    "Size",
    "MD5",
    "SHA256",
    "Ended",
)

# Default caps keep one carve from filling the disk when a footer is missing.
DEFAULT_CAPS = {
    "JPEG": 20 * 1024 * 1024,
    "PNG": 20 * 1024 * 1024,
    "GIF": 10 * 1024 * 1024,
    "PDF": 50 * 1024 * 1024,
    "ZIP": 100 * 1024 * 1024,
}

TYPE_ALIASES = {
    "jpeg": "JPEG",
    "jpg": "JPEG",
    "png": "PNG",
    "gif": "GIF",
    "pdf": "PDF",
    "zip": "ZIP",
}

OUTPUT_NAMES = {
    "JPEG": ("jpg", "jpg"),
    "PNG": ("png", "png"),
    "GIF": ("gif", "gif"),
    "PDF": ("pdf", "pdf"),
    "ZIP": ("zip", "zip"),
}

# Long enough for a header, a PNG IEND+CRC, and a ZIP end record.
OVERLAP = 64


def parse_types(text: str | None) -> list[str]:
    """Return canonical type names. The default is every carvable type."""

    if text is None or text.strip() == "":
        return ["JPEG", "PNG", "GIF", "PDF", "ZIP"]
    chosen: list[str] = []
    for part in text.split(","):
        key = part.strip().lower()
        if key not in TYPE_ALIASES:
            raise UsageError(f"Unknown carve type: {part.strip()}")
        name = TYPE_ALIASES[key]
        if name not in chosen:
            chosen.append(name)
    return chosen


def header_magics(type_name: str) -> tuple[bytes, ...]:
    """Return the header signatures for one carvable type, from the sig table."""

    if type_name == "ZIP":
        # PK\x03\x04 starts a local file. PK\x05\x06 is an empty archive,
        # which has no local-file header.
        return (b"PK\x03\x04", b"PK\x05\x06")
    return tuple(signature.magic for signature in SIGNATURES if signature.name == type_name)


def prepare_carve_directory(raw: str, image: Path, *, force: bool) -> Path:
    """Create the carved-file directory, or refuse a non-empty one.

    The directory must not be the input file and must not sit inside the
    input path. A non-empty directory is refused unless ``force`` is set,
    so two runs do not silently mix their carved files.
    """

    destination = Path(raw).expanduser().resolve()
    image_path = image.resolve()
    if destination == image_path or _is_inside(destination, image_path):
        raise UsageError(
            f"Refusing to write carved files inside the input path {image_path}."
        )
    if destination.exists() and not destination.is_dir():
        raise UsageError(f"Output path is not a directory: {destination}")
    if destination.exists() and any(destination.iterdir()) and not force:
        raise UsageError(
            f"Output directory is not empty: {destination}. Pass --force to write into it."
        )
    destination.mkdir(parents=True, exist_ok=True)
    return destination


def refuse_report_inside_input(report_dir: Path, image: Path) -> None:
    """Refuse a CSV or JSON directory that sits inside the input path."""

    if _is_inside(report_dir.resolve(), image.resolve()):
        raise UsageError(
            f"Refusing to write a report inside the input path {image.resolve()}."
        )


def carve_image(
    image: Path,
    out_dir: Path,
    types: list[str],
    max_size: int | None,
    reader: EvidenceReader,
    *,
    force: bool = False,
) -> list[dict[str, object]]:
    """Scan ``image`` and write one carved file per header that can be bounded."""

    if max_size is not None and max_size <= 0:
        raise UsageError("--max-size must be a positive number of bytes.")
    caps = {
        name: max_size if max_size is not None else DEFAULT_CAPS[name]
        for name in types
    }
    magics = [(name, magic) for name in types for magic in header_magics(name)]
    handle = reader.open_handle(image)
    rows: list[dict[str, object]] = []
    try:
        position = 0
        scanned_until = 0
        carry = b""
        while True:
            chunk = handle.read(reader.chunk_size or CHUNK_SIZE)
            window = carry + chunk
            base = position - len(carry)
            # Search only far enough that a header split across the next
            # chunk is left in the carry, unless this is the last chunk.
            limit = len(window) if not chunk else max(0, len(window) - OVERLAP)
            found = _find_header(window, base, scanned_until, limit, magics)
            if found is None:
                scanned_until = base + limit
                if not chunk:
                    break
                carry = window[-OVERLAP:]
                position += len(chunk)
                continue
            start, type_name = found
            row = _carve_one(handle, image, out_dir, start, type_name, caps[type_name], reader, force)
            if row is None:
                position = start + 1
                scanned_until = position
                handle.seek(position)
                carry = b""
                continue
            rows.append(row)
            # Resume after this object so a nested header is not carved again.
            position = int(row["EndOffset"])
            scanned_until = position
            handle.seek(position)
            carry = b""
            if position >= _file_size(handle):
                break
    finally:
        handle.close()
    return rows


def carve_summary(rows: list[dict[str, object]]) -> str:
    """Count carved files by type for the console."""

    counts: dict[str, int] = {}
    for row in rows:
        name = str(row["Type"])
        counts[name] = counts.get(name, 0) + 1
    lines = [f"Files carved: {len(rows)}"]
    for name in ("JPEG", "PNG", "GIF", "PDF", "ZIP"):
        if name in counts:
            lines.append(f"{name}: {counts[name]}")
    return "\n".join(lines)


def _find_header(
    window: bytes,
    base: int,
    already_scanned: int,
    limit: int,
    magics: list[tuple[str, bytes]],
) -> tuple[int, str] | None:
    """Return the earliest header in ``window`` that has not been scanned yet."""

    best: tuple[int, str] | None = None
    for type_name, magic in magics:
        start_at = max(0, already_scanned - base)
        index = window.find(magic, start_at)
        while index != -1 and index < limit:
            absolute = base + index
            if absolute >= already_scanned and (best is None or absolute < best[0]):
                best = (absolute, type_name)
                break
            index = window.find(magic, index + 1)
    return best


def _carve_one(
    handle,
    image: Path,
    out_dir: Path,
    start: int,
    type_name: str,
    cap: int,
    reader: EvidenceReader,
    force: bool,
) -> dict[str, object] | None:
    """Stream one object to a temp file, then rename it into place."""

    prefix, extension = OUTPUT_NAMES[type_name]
    output_name = f"{prefix}_{start:08X}.{extension}"
    destination = out_dir / output_name
    if destination.exists() and not force:
        raise UsageError(f"Carved file already exists: {destination}. Pass --force to replace it.")
    _refuse_replacing_image(destination, image)
    temporary = out_dir / f".{output_name}.{os.getpid()}.tmp"
    handle.seek(start)
    if type_name == "ZIP" and handle.read(4) == b"PK\x05\x06":
        handle.seek(start)
        if _zip_end(handle, start, _file_size(handle), start) is None:
            # A decoy end record is not an empty archive. Skip it.
            # A valid record that runs past --max-size is still carved,
            # and the copy stops at the cap.
            return None
    handle.seek(start)
    ended = "size cap hit"
    written = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(temporary, flags, 0o600)
    try:
        output_handle = os.fdopen(fd, "wb")
    except BaseException:
        os.close(fd)
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    try:
        with output_handle as output:
            if type_name == "PNG":
                written, ended = _copy_png(handle, output, cap, reader.chunk_size)
            elif type_name == "PDF":
                written, ended = _copy_pdf(handle, output, cap, reader.chunk_size)
            elif type_name == "ZIP":
                written, ended = _copy_zip(handle, output, cap, reader.chunk_size)
            elif type_name == "JPEG":
                written, ended = _copy_until(handle, output, cap, reader.chunk_size, b"\xff\xd9", 3)
            else:
                written, ended = _copy_until(handle, output, cap, reader.chunk_size, b"\x3b", 6)
        os.replace(temporary, destination)
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    md5, sha256 = _hash_file(destination, reader.chunk_size)
    end = start + written
    return {
        "OutputName": output_name,
        "Type": type_name,
        "StartOffset": start,
        "StartOffsetHex": f"0x{start:08X}",
        "EndOffset": end,
        "EndOffsetHex": f"0x{end:08X}",
        "Size": written,
        "MD5": md5,
        "SHA256": sha256,
        "Ended": ended,
    }


def _copy_until(handle, output, cap: int, chunk_size: int, footer: bytes, header_len: int) -> tuple[int, str]:
    """Copy until ``footer`` or the cap. The footer is included."""

    written = 0
    tail = b""
    # The header itself can contain the footer bytes. Start looking after it.
    pending = handle.read(min(header_len, cap))
    output.write(pending)
    written += len(pending)
    while written < cap:
        chunk = handle.read(min(chunk_size, cap - written))
        if not chunk:
            break
        window = tail + chunk
        index = window.find(footer)
        if index != -1:
            # index is relative to tail+chunk. Bytes of tail were already written.
            take = index + len(footer) - len(tail)
            output.write(chunk[:take])
            written += take
            return written, "footer found"
        output.write(chunk)
        written += len(chunk)
        tail = window[-(len(footer) - 1):] if len(footer) > 1 else b""
    return written, "size cap hit"


def _copy_png(handle, output, cap: int, chunk_size: int) -> tuple[int, str]:
    """Copy a PNG through the IEND chunk and its CRC."""

    signature = handle.read(min(8, cap))
    output.write(signature)
    written = len(signature)
    if signature != b"\x89PNG\r\n\x1a\n":
        return written, "size cap hit"
    while written + 12 <= cap:
        header = handle.read(8)
        if len(header) < 8:
            output.write(header)
            return written + len(header), "size cap hit"
        length = int.from_bytes(header[:4], "big")
        chunk_type = header[4:]
        need = length + 4
        if written + 8 + need > cap:
            output.write(header)
            written += 8
            remaining_cap = cap - written
            if remaining_cap > 0:
                piece = handle.read(min(need, remaining_cap))
                output.write(piece)
                written += len(piece)
            return written, "size cap hit"
        output.write(header)
        written += 8
        remaining = need
        while remaining:
            piece = handle.read(min(chunk_size, remaining))
            if not piece:
                return written, "size cap hit"
            output.write(piece)
            written += len(piece)
            remaining -= len(piece)
        if chunk_type == b"IEND":
            return written, "footer found"
    return written, "size cap hit"


def _copy_pdf(handle, output, cap: int, chunk_size: int) -> tuple[int, str]:
    """Copy up to the cap, then keep bytes through the last ``%%EOF``."""

    written = 0
    tail = b""
    last_eof = -1
    while written < cap:
        chunk = handle.read(min(chunk_size, cap - written))
        if not chunk:
            break
        window = tail + chunk
        search_from = 0
        while True:
            index = window.find(b"%%EOF", search_from)
            if index == -1:
                break
            last_eof = written - len(tail) + index + len(b"%%EOF")
            search_from = index + 1
        output.write(chunk)
        written += len(chunk)
        tail = window[-4:]
    if last_eof < 0:
        return written, "size cap hit"
    output.truncate(last_eof)
    return last_eof, "footer found"


def _copy_zip(handle, output, cap: int, chunk_size: int) -> tuple[int, str]:
    """Copy through the first end-of-central-directory record that fits.

    The record is ``PK\\x05\\x06`` plus 18 more bytes, then a comment whose
    length is stored in the last two bytes of that 22-byte record. The
    carved file ends after the comment.
    """

    start = handle.tell()
    written = 0
    tail = b""
    while written < cap:
        chunk = handle.read(min(chunk_size, cap - written))
        if not chunk:
            break
        window = tail + chunk
        output.write(chunk)
        written += len(chunk)
        search_from = 0
        while True:
            index = window.find(b"PK\x05\x06", search_from)
            if index == -1:
                break
            record_at = start + written - len(window) + index
            end = _zip_end(handle, record_at, start + cap, start)
            if end is not None and end <= start + written:
                output.truncate(end - start)
                handle.seek(end)
                return end - start, "footer found"
            if end is not None and end <= start + cap:
                while written < end - start:
                    piece = handle.read(min(chunk_size, end - start - written))
                    if not piece:
                        break
                    output.write(piece)
                    written += len(piece)
                if written == end - start:
                    return written, "footer found"
            search_from = index + 1
        tail = window[-3:]
    return written, "size cap hit"


def _zip_end(handle, record_at: int, limit: int, archive_start: int) -> int | None:
    """Return the exclusive end offset of a ZIP EOCD record, if it fits."""

    current = handle.tell()
    try:
        handle.seek(record_at)
        record = handle.read(22)
        if len(record) < 22 or not record.startswith(b"PK\x05\x06"):
            return None
        comment_len = int.from_bytes(record[20:22], "little")
        end = record_at + 22 + comment_len
        if end > limit or end > _file_size(handle):
            return None
        # A decoy ``PK\x05\x06`` inside member data can invent a comment
        # length that still fits. The central-directory fields have to
        # point back at a real directory, or at an empty archive.
        disk = int.from_bytes(record[4:6], "little")
        start_disk = int.from_bytes(record[6:8], "little")
        entries_here = int.from_bytes(record[8:10], "little")
        entries = int.from_bytes(record[10:12], "little")
        cd_size = int.from_bytes(record[12:16], "little")
        cd_offset = int.from_bytes(record[16:20], "little")
        directory_end = record_at
        if disk != 0 or start_disk != 0:
            return None
        if (
            entries == 0xFFFF
            or cd_size == 0xFFFFFFFF
            or cd_offset == 0xFFFFFFFF
        ):
            zip64 = _zip64_directory(handle, record_at, archive_start)
            if zip64 is None:
                return None
            entries, cd_size, cd_offset, directory_end = zip64
        if entries == 0:
            if entries_here != 0 or cd_size != 0 or cd_offset != 0:
                return None
            return end
        # Offsets in the EOCD are relative to the start of the archive,
        # which may itself sit inside a larger image. A digital signature
        # record may sit between the directory and the end record.
        directory_at = archive_start + cd_offset
        if not _directory_reaches(handle, directory_at, cd_size, directory_end):
            return None
        handle.seek(directory_at)
        signature = handle.read(4)
        if signature != b"PK\x01\x02":
            return None
        return end
    finally:
        handle.seek(current)


def _directory_reaches(handle, directory_at: int, cd_size: int, directory_end: int) -> bool:
    """True when the central directory ends at ``directory_end``.

    A ZIP digital signature, ``PK\\x05\\x05``, may follow the directory.
    """

    classic_end = directory_at + cd_size
    if classic_end == directory_end:
        return True
    if classic_end > directory_end:
        return False
    current = handle.tell()
    try:
        handle.seek(classic_end)
        header = handle.read(6)
        if len(header) < 6 or not header.startswith(b"PK\x05\x05"):
            return False
        signature_len = int.from_bytes(header[4:6], "little")
        return classic_end + 6 + signature_len == directory_end
    finally:
        handle.seek(current)


def _zip64_directory(
    handle, record_at: int, archive_start: int
) -> tuple[int, int, int, int] | None:
    """Return ZIP64 entry count, directory size, directory offset, and directory end."""

    if record_at < 20:
        return None
    current = handle.tell()
    try:
        handle.seek(record_at - 20)
        locator = handle.read(20)
        if len(locator) < 20 or not locator.startswith(b"PK\x06\x07"):
            return None
        zip64_at = archive_start + int.from_bytes(locator[8:16], "little")
        handle.seek(zip64_at)
        record = handle.read(56)
        if len(record) < 56 or not record.startswith(b"PK\x06\x06"):
            return None
        entries = int.from_bytes(record[32:40], "little")
        cd_size = int.from_bytes(record[40:48], "little")
        cd_offset = int.from_bytes(record[48:56], "little")
        return entries, cd_size, cd_offset, zip64_at
    finally:
        handle.seek(current)


def _hash_file(path: Path, chunk_size: int) -> tuple[str, str]:
    md5 = hashlib.md5(usedforsecurity=False)
    sha256 = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            md5.update(chunk)
            sha256.update(chunk)
    return md5.hexdigest(), sha256.hexdigest()


def _file_size(handle) -> int:
    current = handle.tell()
    handle.seek(0, os.SEEK_END)
    size = handle.tell()
    handle.seek(current)
    return size


def _refuse_replacing_image(destination: Path, image: Path) -> None:
    """Refuse a carved path that is the input image.

    ``--out`` may be the directory that holds the image. With ``--force``,
    a generated name that matches the image name would otherwise replace
    the evidence.
    """

    try:
        destination_info = destination.lstat()
        image_info = image.lstat()
    except FileNotFoundError:
        if destination.resolve() == image.resolve():
            raise UsageError(f"Refusing to replace the input image: {image}") from None
        return
    same_file = (
        destination_info.st_dev == image_info.st_dev
        and destination_info.st_ino == image_info.st_ino
    )
    if same_file or destination.resolve() == image.resolve():
        raise UsageError(f"Refusing to replace the input image: {image}")


def _is_inside(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True
