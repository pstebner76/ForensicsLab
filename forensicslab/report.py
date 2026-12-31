"""Assemble a draft examination report from forensicslab JSON outputs.

The report organizes recorded facts. It does not decide what those facts
mean. Each findings section ends with an examiner-notes placeholder so the
examiner writes the interpretation.

JSON may be the current wrapped document or an older bare list. A command
this module does not know is rendered as a generic table, so a later tool
can be cited without a code change here.
"""

from __future__ import annotations

import hashlib
import json
import stat
from pathlib import Path

from forensicslab.evidence import EvidenceReader, UsageError
from forensicslab.output import portable_text

TODO = "TODO"
EXAMINER_NOTES = "TODO: Examiner notes / interpretation"

CASE_FIELDS = (
    ("case_number", "Case number"),
    ("examiner", "Examiner"),
    ("agency", "Agency"),
    ("date", "Date"),
)

KNOWN_COMMANDS = (
    "hash",
    "triage",
    "entropy",
    "sig",
    "match",
    "carve",
    "search",
)

METHODOLOGY = {
    "hash": (
        "The hash command read each file once and recorded MD5, SHA-1, and "
        "SHA-256. A digest identifies the bytes that were read. It does not "
        "identify who wrote the file."
    ),
    "triage": (
        "The triage command listed size and timestamps from filesystem "
        "metadata. It did not read file contents."
    ),
    "entropy": (
        "The entropy command measured Shannon entropy in bits per byte and "
        "recorded the band named by that measurement."
    ),
    "sig": (
        "The sig command compared each file extension with the type indicated "
        "by the first bytes. The table lists rows whose Mismatch value is yes."
    ),
    "match": (
        "The match command compared file hashes with the hash sets named on "
        "the command line. The tables list known-good and known-bad matches "
        "as recorded."
    ),
    "carve": (
        "The carve command copied byte ranges that began with a known header. "
        "The table lists each carved object, its offsets, and its hashes."
    ),
    "search": (
        "The search command recorded keyword hits with a byte offset and a "
        "sector number. The table lists those hits as recorded."
    ),
}


def load_case(case_file: str | None, overrides: dict[str, object]) -> tuple[dict[str, object], Path | None]:
    """Load case metadata. Missing values stay empty so the report can mark them."""

    metadata: dict[str, object] = {
        "case_number": "",
        "examiner": "",
        "agency": "",
        "date": "",
        "evidence": [],
    }
    path = None
    if case_file:
        path = _regular_file(case_file, "case file")
        metadata.update(_parse_case_file(path))
        path = path.resolve()
    for key, value in overrides.items():
        if value:
            metadata[key] = value
    return metadata, path


def collect_json_paths(files: list[str], directories: list[str], recursive: bool) -> list[Path]:
    """Return JSON report paths from explicit files and folders."""

    paths: list[Path] = []
    for value in files:
        paths.append(_regular_file(value, "JSON report"))
    for value in directories:
        root = Path(value).expanduser()
        try:
            info = root.lstat()
        except FileNotFoundError:
            raise UsageError(f"No such directory: {root}") from None
        if stat.S_ISLNK(info.st_mode):
            raise UsageError(f"Refusing to follow symlink: {root}")
        if not stat.S_ISDIR(info.st_mode):
            raise UsageError(f"Not a directory: {root}")
        paths.extend(_json_files(root, recursive))
    unique: list[Path] = []
    seen: set[Path] = set()
    for path in paths:
        resolved = path.resolve()
        if resolved not in seen:
            unique.append(path)
            seen.add(resolved)
    if not unique:
        raise UsageError("Provide at least one JSON report with -f or -d.")
    return unique


def build_report(json_paths: list[Path], metadata: dict[str, object], reader: EvidenceReader) -> str:
    """Return the Markdown draft. Input files are only read."""

    loaded = [_load_json(path, reader) for path in json_paths]
    lines: list[str] = [
        "# Draft forensic examination report",
        "",
        "This draft organizes facts recorded in forensicslab JSON outputs. "
        "It does not interpret those facts. Each findings section ends with "
        "an examiner-notes placeholder.",
        "",
        "## Case information",
        "",
    ]
    lines.extend(_case_table(metadata))
    lines.extend(["", "## Evidence and integrity", ""])
    lines.extend(_integrity_section(loaded))
    lines.extend(["", "## Tools used", ""])
    lines.extend(_tools_table(loaded))

    by_command: dict[str, list[dict[str, object]]] = {}
    for item in loaded:
        by_command.setdefault(str(item["command"]), []).append(item)

    for command in KNOWN_COMMANDS:
        if command in by_command:
            lines.extend(_command_section(command, by_command[command]))
    for command, items in by_command.items():
        if command not in KNOWN_COMMANDS:
            lines.extend(_generic_section(command, items))

    lines.extend(["", "## Appendix: input JSON files", ""])
    lines.extend(_appendix(loaded))
    lines.append("")
    return "\n".join(lines)


def markdown_cell(value: object) -> str:
    """Escape one untrusted value for a Markdown table cell or paragraph."""

    text = portable_text("" if value is None else str(value))
    if not isinstance(text, str):
        text = str(text)
    text = text.replace("\r", " ").replace("\n", " ")
    escaped: list[str] = []
    for char in text:
        if char in "\\`*_{}[]()#+-.!|<>":
            escaped.append("\\" + char)
        else:
            escaped.append(char)
    return "".join(escaped)


def _case_table(metadata: dict[str, object]) -> list[str]:
    lines = ["| Field | Value |", "| --- | --- |"]
    for key, label in CASE_FIELDS:
        value = str(metadata.get(key) or "").strip()
        shown = markdown_cell(value) if value else f"{TODO}: {label.lower()}"
        lines.append(f"| {label} | {shown} |")
    evidence = metadata.get("evidence") or []
    if not evidence:
        lines.append(f"| Evidence | {TODO}: evidence item IDs and descriptions |")
    else:
        for index, item in enumerate(evidence, start=1):
            lines.append(f"| Evidence {index} | {markdown_cell(item)} |")
    return lines


def _integrity_section(loaded: list[dict[str, object]]) -> list[str]:
    lines = [
        "Hashes recorded by hash, triage, and match are listed below. "
        "Triage does not hash file contents, so a triage row contributes "
        "the path and size only.",
        "",
        "| Source | Path | Size | SHA-256 |",
        "| --- | --- | --- | --- |",
    ]
    rows = 0
    for item in loaded:
        command = item["command"]
        if command not in {"hash", "triage", "match"}:
            continue
        for row in item["rows"]:
            digest = row.get("SHA256") or ""
            if not digest and str(row.get("HashType", "")).upper() == "SHA256":
                digest = row.get("Hash") or ""
            lines.append(
                "| "
                + " | ".join(
                    markdown_cell(part)
                    for part in (
                        command,
                        row.get("FullPath", ""),
                        row.get("Size", ""),
                        digest,
                    )
                )
                + " |"
            )
            rows += 1
    if rows == 0:
        lines.append("|  |  |  | No hash, triage, or match rows were supplied. |")
    lines.extend(
        [
            "",
            "Image verification results:",
            "",
            f"{TODO}: image verification results",
        ]
    )
    return lines


def _tools_table(loaded: list[dict[str, object]]) -> list[str]:
    lines = [
        "| Tool | Version | Command line | Started | Ended | Host OS | Inputs |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in loaded:
        provenance = item["provenance"]
        started = _clock(provenance, "StartedUtc", "StartedLocal")
        ended = _clock(provenance, "EndedUtc", "EndedLocal")
        inputs = provenance.get("Inputs") or []
        if isinstance(inputs, list):
            input_text = ", ".join(str(part) for part in inputs)
        else:
            input_text = str(inputs)
        lines.append(
            "| "
            + " | ".join(
                markdown_cell(part)
                for part in (
                    provenance.get("Tool") or item["command"],
                    provenance.get("Version") or f"{TODO}: tool version",
                    provenance.get("CommandLine") or f"{TODO}: command line",
                    started,
                    ended,
                    provenance.get("HostOS") or f"{TODO}: host OS",
                    input_text or f"{TODO}: input paths",
                )
            )
            + " |"
        )
    return lines


def _command_section(command: str, items: list[dict[str, object]]) -> list[str]:
    lines = ["", f"## {command} findings", "", METHODOLOGY[command], ""]
    rows = [row for item in items for row in item["rows"]]
    if command == "sig":
        rows = [row for row in rows if str(row.get("Mismatch", "")).lower() == "yes"]
        lines.extend(_table(rows, ("FullPath", "Extension", "DetectedType", "Mismatch")))
    elif command == "match":
        good = [row for row in rows if str(row.get("SetKind", "")) == "known-good"]
        bad = [row for row in rows if str(row.get("SetKind", "")) == "known-bad"]
        skipped = sum(int(item.get("skipped") or 0) for item in items)
        if skipped:
            lines.append(f"Malformed hash-set lines skipped: {skipped}")
            lines.append("")
        lines.extend(["Known-good matches:", ""])
        lines.extend(_table(good, ("FullPath", "HashType", "Hash", "SetName", "SetKind")))
        lines.extend(["", "Known-bad matches:", ""])
        lines.extend(_table(bad, ("FullPath", "HashType", "Hash", "SetName", "SetKind")))
    elif command == "carve":
        lines.extend(
            _table(
                rows,
                ("OutputName", "Type", "StartOffset", "StartOffsetHex", "EndOffset", "Size", "MD5", "SHA256", "Ended"),
            )
        )
    elif command == "search":
        lines.extend(
            _table(rows, ("FullPath", "Keyword", "Encoding", "Offset", "OffsetHex", "Sector", "Preview"))
        )
    elif command == "hash":
        lines.extend(_table(rows, ("FullPath", "Size", "MD5", "SHA1", "SHA256")))
    elif command == "triage":
        lines.extend(
            _table(
                rows,
                (
                    "FullPath",
                    "Size",
                    "ModifiedTimeUtc",
                    "AccessTimeUtc",
                    "MetadataChangeTimeUtc",
                    "CreationTimeUtc",
                ),
            )
        )
    elif command == "entropy":
        lines.extend(_table(rows, ("FullPath", "Size", "Entropy", "Band")))
    else:
        lines.extend(_generic_table(rows))
    lines.extend(["", "### Examiner notes / interpretation", "", EXAMINER_NOTES])
    return lines


def _generic_section(command: str, items: list[dict[str, object]]) -> list[str]:
    lines = [
        "",
        f"## {markdown_cell(command)} findings",
        "",
        "This JSON came from a command this report does not have a dedicated "
        "section for. The table lists the recorded fields.",
        "",
    ]
    rows = [row for item in items for row in item["rows"]]
    lines.extend(_generic_table(rows))
    lines.extend(["", "### Examiner notes / interpretation", "", EXAMINER_NOTES])
    return lines


def _generic_table(rows: list[dict[str, object]]) -> list[str]:
    if not rows:
        return ["No rows were recorded."]
    fields: list[str] = []
    for row in rows:
        for key in row:
            if key not in fields:
                fields.append(str(key))
    return _table(rows, tuple(fields))


def _table(rows: list[dict[str, object]], fields: tuple[str, ...]) -> list[str]:
    if not rows:
        return ["No rows were recorded."]
    lines = [
        "| " + " | ".join(markdown_cell(field) for field in fields) + " |",
        "| " + " | ".join("---" for _ in fields) + " |",
    ]
    for row in rows:
        lines.append("| " + " | ".join(markdown_cell(row.get(field, "")) for field in fields) + " |")
    return lines


def _appendix(loaded: list[dict[str, object]]) -> list[str]:
    lines = ["| Path | SHA-256 | Command |", "| --- | --- | --- |"]
    for item in loaded:
        lines.append(
            "| "
            + " | ".join(
                markdown_cell(part)
                for part in (item["path"], item["sha256"], item["command"])
            )
            + " |"
        )
    return lines


def _clock(provenance: dict[str, object], utc_key: str, local_key: str) -> str:
    utc = str(provenance.get(utc_key) or "")
    local = str(provenance.get(local_key) or "")
    if utc and local:
        return f"{utc} ({local})"
    if utc or local:
        return utc or local
    return f"{TODO}: timestamp"


def _load_json(path: Path, reader: EvidenceReader) -> dict[str, object]:
    handle = reader.open_handle(path)
    try:
        raw = handle.read()
    finally:
        handle.close()
    digest = hashlib.sha256(raw).hexdigest()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise UsageError(f"Cannot read JSON report {path}: {exc}") from None
    command, rows, provenance, skipped = _split_payload(path, payload)
    return {
        "path": str(path),
        "sha256": digest,
        "command": command,
        "rows": rows,
        "provenance": provenance,
        "skipped": skipped,
    }


def _split_payload(
    path: Path, payload: object
) -> tuple[str, list[dict[str, object]], dict[str, object], int]:
    provenance: dict[str, object] = {}
    rows: list[dict[str, object]] = []
    skipped = 0
    command = path.stem
    if isinstance(payload, list):
        rows = _object_rows(path, payload)
    elif isinstance(payload, dict):
        raw_provenance = payload.get("Provenance")
        if isinstance(raw_provenance, dict):
            provenance = raw_provenance
            if provenance.get("Tool"):
                command = str(provenance["Tool"])
        if isinstance(payload.get("Rows"), list):
            rows = _object_rows(path, payload["Rows"])
        elif isinstance(payload.get("Matches"), list):
            rows = _object_rows(path, payload["Matches"])
            command = str(provenance.get("Tool") or "match")
            skipped = int(payload.get("SkippedLines") or 0)
        else:
            # A future command may write one object, with or without provenance.
            row = {key: value for key, value in payload.items() if key != "Provenance"}
            if row:
                rows = [row]
    else:
        raise UsageError(f"JSON report is not an object or a list: {path}")
    return command, rows, provenance, skipped


def _object_rows(path: Path, payload: list[object]) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for index, row in enumerate(payload):
        if not isinstance(row, dict):
            raise UsageError(f"JSON report {path} has a non-object row at index {index}.")
        rows.append(row)
    return rows


def _parse_case_file(path: Path) -> dict[str, object]:
    reader = EvidenceReader()
    handle = reader.open_handle(path)
    try:
        raw = handle.read()
    finally:
        handle.close()
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeError as exc:
        raise UsageError(f"Cannot read case file {path}: {exc}") from None
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            raise UsageError(f"Cannot read case file {path}: {exc}") from None
        if not isinstance(payload, dict):
            raise UsageError(f"Case file must be a JSON object: {path}")
        evidence = payload.get("evidence") or payload.get("Evidence") or []
        if isinstance(evidence, str):
            evidence = [evidence]
        elif not isinstance(evidence, list):
            raise UsageError(f"Case file evidence must be a string or a list: {path}")
        return {
            "case_number": str(payload.get("case_number") or payload.get("CaseNumber") or ""),
            "examiner": str(payload.get("examiner") or payload.get("Examiner") or ""),
            "agency": str(payload.get("agency") or payload.get("Agency") or ""),
            "date": str(payload.get("date") or payload.get("Date") or ""),
            "evidence": [str(item) for item in evidence],
        }
    metadata: dict[str, object] = {"evidence": []}
    names = {
        "case number": "case_number",
        "casenumber": "case_number",
        "examiner": "examiner",
        "agency": "agency",
        "date": "date",
    }
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#") or ":" not in line:
            continue
        key, value = line.split(":", 1)
        label = key.strip().lower()
        if label == "evidence":
            metadata.setdefault("evidence", [])
            assert isinstance(metadata["evidence"], list)
            metadata["evidence"].append(value.strip())
        elif label in names:
            metadata[names[label]] = value.strip()
    return metadata


def _json_files(root: Path, recursive: bool) -> list[Path]:
    found: list[Path] = []
    entries = sorted(root.iterdir(), key=lambda path: path.name)
    for entry in entries:
        try:
            info = entry.lstat()
        except OSError as exc:
            raise UsageError(f"Cannot read report directory entry {entry}: {exc}") from None
        if stat.S_ISLNK(info.st_mode):
            continue
        if stat.S_ISDIR(info.st_mode) and recursive:
            found.extend(_json_files(entry, recursive))
        elif stat.S_ISREG(info.st_mode) and entry.suffix.lower() == ".json":
            found.append(entry)
    return found


def _regular_file(value: str, label: str) -> Path:
    path = Path(value).expanduser()
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise UsageError(f"No such {label}: {path}") from None
    if stat.S_ISLNK(info.st_mode):
        raise UsageError(f"Refusing to follow symlink: {path}")
    if not stat.S_ISREG(info.st_mode):
        raise UsageError(f"Not a regular file: {path}")
    return path
