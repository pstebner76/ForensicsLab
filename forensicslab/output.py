"""Console, CSV, and JSON writers shared by every subcommand.

Column order is part of the tool's contract. The same tuple drives the
console lines, the CSV header, and the JSON keys, so a row cannot silently
gain a different shape in one format. CSV is aimed at Timeline Explorer:
UTF-8 with a byte-order mark, and CRLF line endings (the csv module's
default). JSON is UTF-8 without a BOM, indented, with non-ASCII paths
left as themselves.
"""

import csv
import json
import os
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path


def ordered_rows(
    rows: Sequence[Mapping[str, object]], fields: Sequence[str]
) -> list[dict[str, object]]:
    """Copy rows so each dict's keys are exactly ``fields``, in that order.

    A missing key raises ``KeyError`` here, instead of becoming a blank
    cell that an examiner might trust.
    """

    return [{field: portable_text(row[field]) for field in fields} for row in rows]


def portable_text(value: object) -> object:
    """Make a path safe to encode as UTF-8.

    POSIX allows filenames that are not UTF-8. Python represents those
    bytes as lone surrogates (``surrogateescape``). A strict UTF-8 encode
    then raises ``UnicodeEncodeError`` and the export dies mid-file.
    Round-tripping through ``surrogateescape`` and ``backslashreplace``
    keeps the byte in the cell as ``\\xff`` and leaves real Unicode alone.
    """

    if not isinstance(value, str):
        return value
    text = value.encode("utf-8", "surrogateescape").decode("utf-8", "backslashreplace")
    # Filenames are untrusted. A hostile name can contain ESC or other
    # control bytes that a terminal would interpret. Escape C0, DEL, and
    # C1 controls so console, CSV, and JSON show the bytes instead.
    escaped: list[str] = []
    for char in text:
        code = ord(char)
        if code < 32 or 127 <= code <= 159:
            escaped.append(f"\\x{code:02x}")
        else:
            escaped.append(char)
    return "".join(escaped)


def write_console(rows: Sequence[Mapping[str, object]], fields: Sequence[str]) -> None:
    """Print one block per file. Blocks are separated by a blank line."""

    ordered = ordered_rows(rows, fields)
    if not ordered:
        print("No files found.")
        return
    for index, row in enumerate(ordered):
        if index:
            print()
        for field in fields:
            print(f"{field}: {row[field]}")


def write_csv(
    directory: Path,
    stem: str,
    rows: Sequence[Mapping[str, object]],
    fields: Sequence[str],
) -> Path:
    """Write ``<stem>.csv`` into ``directory`` and return that path.

    ``newline=""`` is required by the ``csv`` module. It lets the writer
    emit ``\\r\\n`` itself. Opening the file in text mode without that
    argument would turn each row break into ``\\r\\r\\n`` on Windows.

    ``utf-8-sig`` writes a BOM so Excel and Timeline Explorer read the
    file as UTF-8 instead of guessing a legacy code page and splitting a
    non-ASCII path into the wrong columns.
    """

    temporary, destination = stage_csv(directory, stem, rows, fields)
    publish_staged([(temporary, destination)])
    return destination


def stage_csv(
    directory: Path,
    stem: str,
    rows: Sequence[Mapping[str, object]],
    fields: Sequence[str],
) -> tuple[Path, Path]:
    """Write the CSV to a temp file. Return ``(temporary, destination)``.

    The destination is not replaced until :func:`publish_staged`. A failed
    JSON write can then throw the temp CSV away and leave the previous
    ``hash.csv`` in place.
    """

    destination = directory / f"{stem}.csv"
    ordered = ordered_rows(rows, fields)

    def write(handle) -> None:
        writer = csv.DictWriter(handle, fieldnames=list(fields), extrasaction="raise")
        writer.writeheader()
        writer.writerows(ordered)

    temporary = _write_temp(directory, destination.name, "utf-8-sig", write)
    return temporary, destination


def write_json(
    directory: Path,
    stem: str,
    rows: Sequence[Mapping[str, object]],
    fields: Sequence[str],
) -> Path:
    """Write ``<stem>.json`` as a list of objects and return that path."""

    temporary, destination = stage_json(directory, stem, rows, fields)
    publish_staged([(temporary, destination)])
    return destination


def stage_text(directory: Path, name: str, text: str) -> tuple[Path, Path]:
    """Write one text file to a temp file. Return ``(temporary, destination)``."""

    destination = directory / name

    def write(handle) -> None:
        handle.write(text)

    temporary = _write_temp(directory, destination.name, "utf-8", write)
    return temporary, destination


def stage_json_document(directory: Path, stem: str, document: object) -> tuple[Path, Path]:
    """Write one JSON document to a temp file. Return ``(temporary, destination)``."""

    destination = directory / f"{stem}.json"
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"

    def write(handle) -> None:
        handle.write(text)

    temporary = _write_temp(directory, destination.name, "utf-8", write)
    return temporary, destination


def stage_json(
    directory: Path,
    stem: str,
    rows: Sequence[Mapping[str, object]],
    fields: Sequence[str],
) -> tuple[Path, Path]:
    """Write the JSON to a temp file. Return ``(temporary, destination)``."""

    destination = directory / f"{stem}.json"
    ordered = ordered_rows(rows, fields)
    text = json.dumps(ordered, indent=2, ensure_ascii=False) + "\n"

    def write(handle) -> None:
        handle.write(text)

    temporary = _write_temp(directory, destination.name, "utf-8", write)
    return temporary, destination


def publish_staged(staged: Sequence[tuple[Path, Path]]) -> None:
    """Rename every staged temp file onto its destination.

    Both temps are written before either rename. A failure while writing
    therefore leaves the previous CSV and JSON untouched. The renames
    themselves are one file at a time: if the second rename fails, the
    first report has already been replaced. That window is one syscall,
    not the whole write.
    """

    try:
        for temporary, destination in staged:
            os.replace(temporary, destination)
    except BaseException:
        # Includes KeyboardInterrupt. Cleanup must not replace this error.
        discard_staged(staged)
        raise


def discard_staged(staged: Sequence[tuple[Path, Path]]) -> None:
    """Remove temp files that were not renamed into place.

    Cleanup is best-effort. If unlink fails, the original write or rename
    error is the one the caller must see.
    """

    for temporary, _destination in staged:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def _write_temp(directory: Path, name: str, encoding: str, write: Callable[[object], None]) -> Path:
    """Write ``name`` to a new temp file and return that temp path.

    The temp file is created with ``O_EXCL`` and ``O_NOFOLLOW``, so a
    symlink parked under the temp name is not followed and not truncated.
    ``os.replace`` later swaps the directory entry. It does not open the
    old path, so a symlink at the destination is replaced rather than
    followed.

    Callers still refuse that symlink up front. Replacing it would drop
    the link the analyst created, which is a surprising side effect even
    though the target file would survive.
    """

    temporary = directory / f".{name}.{os.getpid()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(temporary, flags, 0o644)
    try:
        handle = os.fdopen(fd, "w", encoding=encoding, newline="")
    except BaseException:
        os.close(fd)
        _discard_one(temporary)
        raise
    try:
        with handle:
            write(handle)
    except BaseException:
        _discard_one(temporary)
        raise
    return temporary


def _discard_one(temporary: Path) -> None:
    """Remove one temp file. A cleanup error must not hide the write error."""

    try:
        temporary.unlink(missing_ok=True)
    except OSError:
        pass
