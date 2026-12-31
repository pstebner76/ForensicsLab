"""One command, three subcommands, one set of flags.

``forensicslab hash``, ``forensicslab triage``, and ``forensicslab entropy``
take the same ``-f``, ``-d``, ``--csv``, and ``--json`` arguments. The
tools return rows and error strings. They do not print, and they do not
pick an exit code. That split is what makes them easy to test, and it is
what a later hash-set matcher can call without dragging the CLI along.

Exit codes:

- 0: the run finished. Skipped symlinks and an empty directory are still 0.
- 1: at least one file or directory could not be read. Rows for the files
  that could be read are still written.
- 2: the arguments are wrong, a symlink was passed in explicitly, or an
  output directory would have been created inside a ``-d`` tree.

``argparse`` uses exit code 2 on its own for unknown flags and a missing
subcommand. That happens inside ``parse_args``, before this function
returns.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import sys
from pathlib import Path

from forensicslab import __version__
from forensicslab.entropy import ENTROPY_FIELDS, entropy_paths
from forensicslab.evidence import (
    EvidenceReader,
    UsageError,
    prepare_output_directory,
    refuse_output_alias,
    scan,
    validate_directory,
    validate_file,
)
from forensicslab.carve import (
    CARVE_FIELDS,
    carve_image,
    carve_summary,
    parse_types,
    prepare_carve_directory,
    refuse_report_inside_input,
)
from forensicslab.hashing import HASH_FIELDS, hash_paths
from forensicslab.search import (
    SEARCH_FIELDS,
    load_keywords,
    search_paths,
    search_summary,
    validate_search,
)
from forensicslab.hashsets import MATCH_FIELDS, build_index, load_hash_set, match_paths, match_summary
from forensicslab.signatures import SIG_FIELDS, sig_paths, sig_summary
from forensicslab.output import (
    discard_staged,
    portable_text,
    publish_staged,
    stage_csv,
    stage_json_document,
    stage_text,
    write_console,
)
from forensicslab.provenance import (
    build_provenance,
    portable_provenance,
    start_clock,
    wrap_match,
    wrap_rows,
)
from forensicslab.report import build_report, collect_json_paths, load_case
from forensicslab.triage import TRIAGE_FIELDS, triage_paths

EXAMPLES = """
examples:
  forensicslab hash -f suspicious.bin
  forensicslab hash -d evidence/ --csv out/ --json out/
  forensicslab triage -d evidence/ --csv out/
  forensicslab entropy -f suspicious.bin --csv out/
  forensicslab sig -d evidence/ --csv out/
  forensicslab match -d evidence/ --good known-good.txt --bad known-bad.txt
  forensicslab carve -f disk.dd --out carved/ --csv carved/
  forensicslab search -f disk.dd -k password --csv out/
  forensicslab report -d out/ --case-file case.txt --out report/
  python triage.py suspicious.bin
""".strip()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="forensicslab",
        description=(
            "Read-only file utilities for DFIR practice. Evidence is opened "
            "for reading and is not modified. --csv and --json write outside "
            "any directory you passed with -d."
        ),
        epilog=EXAMPLES,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"forensicslab {__version__}",
    )
    subcommands = parser.add_subparsers(dest="command", required=True, metavar="command")

    hash_parser = subcommands.add_parser(
        "hash",
        help="MD5, SHA-1, and SHA-256 of each file, from one read.",
        description=(
            "Hash file contents. MD5 and SHA-1 are included because existing "
            "hash sets still use them. SHA-256 is the integrity value to "
            "compare when you have a trusted digest. Each file is read once."
        ),
    )
    triage_parser = subcommands.add_parser(
        "triage",
        help="List size and timestamps without reading file contents.",
        description=(
            "List size, modification time, and access time. The ctime field "
            "is split into MetadataChangeTimeUtc and CreationTimeUtc so the "
            "column name matches what this operating system actually stores. "
            "The column that stat() cannot provide is left blank."
        ),
    )
    entropy_parser = subcommands.add_parser(
        "entropy",
        help="Shannon entropy of each file, in bits per byte.",
        description=(
            "Measure how even each file's byte values are. The band is a "
            "triage hint. Packed, encrypted, and compressed files can all "
            "score as very-high."
        ),
    )
    sig_parser = subcommands.add_parser(
        "sig",
        help="Compare each file's extension with its magic bytes.",
        description=(
            "Read the first bytes of each file and name the type those bytes "
            "match. Mismatch is yes when the extension does not fit that type, "
            "or when a known extension claims a type the bytes do not support. "
            "A .docx file is a ZIP archive, so that pair is not a mismatch. "
            "triage does not sniff types; this command owns the signature table."
        ),
    )
    match_parser = subcommands.add_parser(
        "match",
        help="Compare file hashes with known-good and known-bad hash sets.",
        description=(
            "Hash each file once, then look the digests up in the hash sets "
            "you pass with --good and --bad. A set may be one hash per line, "
            "an md5sum-style line, or a CSV with an MD5, SHA-1, or SHA-256 "
            "column. The hash type is detected from the digest length."
        ),
    )
    match_parser.add_argument(
        "--good",
        action="append",
        default=[],
        metavar="PATH",
        help="Known-good hash set. Repeat the flag for another set.",
    )
    match_parser.add_argument(
        "--bad",
        action="append",
        default=[],
        metavar="PATH",
        help="Known-bad hash set. Repeat the flag for another set.",
    )
    search_parser = subcommands.add_parser(
        "search",
        help="Search a raw image or files for keywords.",
        description=(
            "Search file bytes for keywords. ASCII/UTF-8 and UTF-16LE are "
            "searched by default. Matching folds ASCII letters unless "
            "--case-sensitive is set. --regex treats each keyword as an "
            "ASCII byte regex. The input is opened read-only and read in chunks."
        ),
    )
    search_parser.add_argument(
        "-k",
        "--keyword",
        dest="keywords",
        action="append",
        default=[],
        metavar="TEXT",
        help="Keyword to search for. Repeat the flag for another keyword.",
    )
    search_parser.add_argument(
        "--keywords-file",
        metavar="PATH",
        help="File of keywords, one per line. Lines starting with # are comments.",
    )
    search_parser.add_argument(
        "--utf16be",
        action="store_true",
        help="Also search UTF-16BE. UTF-16LE and ASCII/UTF-8 are always searched.",
    )
    search_parser.add_argument(
        "--case-sensitive",
        action="store_true",
        help="Match case exactly. The default folds ASCII letters.",
    )
    search_parser.add_argument(
        "--regex",
        action="store_true",
        help="Treat each keyword as an ASCII byte-level regular expression.",
    )
    search_parser.add_argument(
        "--sector-size",
        type=int,
        default=512,
        metavar="BYTES",
        help="Sector size used for the Sector column. Default: 512.",
    )
    for subparser in (hash_parser, triage_parser, entropy_parser, sig_parser, match_parser, search_parser):
        _add_common_arguments(subparser)

    carve_parser = subcommands.add_parser(
        "carve",
        help="Carve files out of a raw image by header and footer.",
        description=(
            "Scan a raw image or other binary file for JPEG, PNG, GIF, PDF, "
            "and ZIP headers. The input is opened read-only and read in chunks. "
            "Carved files are written to --out. --csv and --json write the report."
        ),
    )
    carve_parser.add_argument(
        "-f",
        "--file",
        required=True,
        metavar="PATH",
        help="Raw image or binary file to scan. Opened read-only.",
    )
    carve_parser.add_argument(
        "--out",
        required=True,
        metavar="DIR",
        help="Directory for carved files. Must be empty unless --force is set.",
    )
    carve_parser.add_argument(
        "--types",
        metavar="LIST",
        help="Comma-separated types to carve: jpeg, png, gif, pdf, zip. Default: all of them.",
    )
    carve_parser.add_argument(
        "--max-size",
        type=int,
        metavar="BYTES",
        help="Stop a carve after this many bytes if no footer is found. Overrides the per-type cap.",
    )
    carve_parser.add_argument(
        "--force",
        action="store_true",
        help="Allow --out to be a non-empty directory, and replace a carved file of the same name.",
    )
    carve_parser.add_argument(
        "--csv",
        metavar="DIR",
        help="Directory to write carve.csv into.",
    )
    carve_parser.add_argument(
        "--json",
        metavar="DIR",
        help="Directory to write carve.json into.",
    )

    report_parser = subcommands.add_parser(
        "report",
        help="Assemble a draft Markdown report from JSON outputs.",
        description=(
            "Read forensicslab JSON reports and write a draft examination "
            "report. The draft organizes recorded facts and leaves examiner "
            "notes blank. Input JSON files are opened read-only."
        ),
    )
    report_parser.add_argument(
        "-f",
        "--file",
        dest="files",
        action="append",
        metavar="PATH",
        help="JSON report to include. Repeat the flag for another file.",
    )
    report_parser.add_argument(
        "-d",
        "--directory",
        dest="directories",
        action="append",
        metavar="PATH",
        help="Folder of JSON reports. Repeat the flag to add another folder.",
    )
    report_parser.add_argument(
        "-r",
        "--recursive",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enter subdirectories when reading a folder of JSON reports.",
    )
    report_parser.add_argument("--case-number", metavar="TEXT", help="Case number.")
    report_parser.add_argument("--examiner", metavar="TEXT", help="Examiner name.")
    report_parser.add_argument("--agency", metavar="TEXT", help="Agency name.")
    report_parser.add_argument("--date", metavar="TEXT", help="Examination date.")
    report_parser.add_argument(
        "--evidence",
        action="append",
        default=[],
        metavar="TEXT",
        help="Evidence item ID and description. Repeat the flag for another item.",
    )
    report_parser.add_argument(
        "--case-file",
        metavar="PATH",
        help="Case metadata file. Text key: value lines, or a JSON object.",
    )
    report_parser.add_argument(
        "--out",
        metavar="DIR",
        help="Directory to write report.md into.",
    )
    return parser


def _add_common_arguments(parser: argparse.ArgumentParser) -> None:
    """Attach the flags every subcommand accepts.

    A function, not a parent parser, keeps the defaults from being shared
    mutable lists. ``action="append"`` stores ``None`` when the flag is
    omitted; ``main`` turns that into a new list per run.
    """

    parser.add_argument(
        "-f",
        "--file",
        dest="files",
        action="append",
        metavar="PATH",
        help="Regular file to include. Repeat the flag for another file.",
    )
    parser.add_argument(
        "-d",
        "--directory",
        dest="directories",
        action="append",
        metavar="PATH",
        help="Directory of regular files to include. Repeat the flag to add another directory.",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Enter subdirectories when scanning a directory. This is the "
            "default. Pass --no-recursive to stay in the top directory."
        ),
    )
    parser.add_argument(
        "--csv",
        metavar="DIR",
        help="Directory to write a UTF-8 CSV file into. Timeline Explorer can open it.",
    )
    parser.add_argument(
        "--json",
        metavar="DIR",
        help="Directory to write a JSON file into.",
    )


def main(argv: list[str] | None = None) -> int:
    """Run one subcommand. Return a process exit code. Do not call ``sys.exit``."""

    parser = build_parser()
    args = parser.parse_args(argv)
    started = start_clock()
    if args.command == "carve":
        return _run_carve(args, argv, started)
    if args.command == "report":
        return _run_report(args)
    try:
        files = [validate_file(value) for value in (args.files or [])]
        directories = [validate_directory(value) for value in (args.directories or [])]
        if not files and not directories:
            raise UsageError("Provide at least one -f file or -d directory.")
        csv_dir = (
            prepare_output_directory(args.csv, directories) if args.csv else None
        )
        json_dir = (
            prepare_output_directory(args.json, directories) if args.json else None
        )
        found = scan(files, directories, recursive=args.recursive)
        hash_sets = []
        if args.command == "match":
            good_sets = args.good or []
            bad_sets = args.bad or []
            if not good_sets and not bad_sets:
                raise UsageError("Provide at least one --good or --bad hash set.")
            for value in good_sets:
                hash_sets.append(load_hash_set(Path(value).expanduser(), "known-good"))
            for value in bad_sets:
                hash_sets.append(load_hash_set(Path(value).expanduser(), "known-bad"))
        keywords: list[str] = []
        keywords_path = None
        if args.command == "search":
            keywords, keywords_path = load_keywords(args.keywords or [], args.keywords_file)
            encodings = ["utf-8", "utf-16le"]
            if args.utf16be:
                encodings.append("utf-16be")
            validate_search(
                keywords,
                encodings,
                args.case_sensitive,
                args.regex,
                args.sector_size,
            )
    except UsageError as exc:
        _emit(sys.stderr, str(portable_text(f"error: {exc}")))
        return 2
    except OSError as exc:
        # stat or mkdir failed. The path may be valid and still unreadable.
        _emit(sys.stderr, f"error: {exc.strerror or exc}")
        return 1

    reader = EvidenceReader()
    summary = ""
    if args.command == "hash":
        rows, read_errors = hash_paths(list(found.files), reader)
        fields = HASH_FIELDS
        stem = "hash"
    elif args.command == "triage":
        rows, read_errors = triage_paths(list(found.files))
        fields = TRIAGE_FIELDS
        stem = "triage"
    elif args.command == "entropy":
        rows, read_errors = entropy_paths(list(found.files), reader)
        fields = ENTROPY_FIELDS
        stem = "entropy"
    elif args.command == "sig":
        rows, read_errors = sig_paths(list(found.files), reader)
        fields = SIG_FIELDS
        stem = "sig"
        summary = sig_summary(rows)
    elif args.command == "match":
        rows, read_errors, hashed = match_paths(
            list(found.files), reader, build_index(hash_sets)
        )
        fields = MATCH_FIELDS
        stem = "match"
        summary = match_summary(rows, hashed)
        skipped = sum(hash_set.skipped for hash_set in hash_sets)
        if skipped:
            examples = []
            for hash_set in hash_sets:
                for line_number in hash_set.skipped_lines:
                    examples.append(f"{hash_set.path}:{line_number}")
            shown = ", ".join(examples[:5])
            _emit(
                sys.stderr,
                str(
                    portable_text(
                        f"warning: skipped {skipped} malformed hash-set lines"
                        + (f" (for example {shown})" if shown else "")
                    )
                ),
            )
    elif args.command == "search":
        rows, read_errors = search_paths(
            list(found.files),
            reader,
            keywords,
            encodings=encodings,
            case_sensitive=args.case_sensitive,
            regex=args.regex,
            sector_size=args.sector_size,
        )
        fields = SEARCH_FIELDS
        stem = "search"
        summary = search_summary(rows)
    else:
        _emit(sys.stderr, f"error: Unknown command {args.command}")
        return 2

    # Diagnostics go to stderr so a person can redirect stdout and still
    # have only the records in the redirect.
    if reader.atime_warning:
        _emit(sys.stderr, str(portable_text(reader.atime_warning)))
    for note in found.notes:
        _emit(sys.stderr, str(portable_text(note)))

    try:
        if args.command == "match" and not rows:
            print("No matches.")
        elif args.command == "search" and not rows:
            print("No hits.")
        else:
            write_console(rows, fields)
        if summary:
            print()
            print(summary)
        # stdout is block-buffered when it is not a terminal. Flush before the
        # stderr "Wrote" lines so the records stay above those lines in a log.
        sys.stdout.flush()
    except UnicodeEncodeError as exc:
        _emit(sys.stderr, f"error: Cannot encode output: {exc}")
        return 1
    except OSError as exc:
        # ``forensicslab hash -f a | head`` closes the pipe early. On POSIX
        # that is BrokenPipeError. On Windows the same close is often
        # OSError EINVAL. Without this handler Python exits 120 during the
        # shutdown flush. A closed pipe is not a failed read.
        if not _closed_stdout(exc):
            raise
        _silence_stdout()
    write_failed = False
    policy_refusal = False
    staged: list[tuple[Path, Path]] = []
    try:
        protected = list(found.files)
        if args.command == "match":
            protected.extend(hash_set.path for hash_set in hash_sets)
        if args.command == "search" and keywords_path is not None:
            protected.append(keywords_path)
        if csv_dir is not None:
            refuse_output_alias(csv_dir / f"{stem}.csv", protected)
        if json_dir is not None:
            refuse_output_alias(json_dir / f"{stem}.json", protected)
        # Write every temp file before renaming any of them. A failure
        # while writing JSON must not replace hash.csv and leave the old
        # hash.json beside it.
        if csv_dir is not None:
            staged.append(stage_csv(csv_dir, stem, rows, fields))
        if json_dir is not None:
            inputs = [str(path) for path in files] + [str(path) for path in directories]
            if args.command == "match":
                inputs.extend(str(hash_set.path) for hash_set in hash_sets)
            if args.command == "search" and keywords_path is not None:
                inputs.append(str(keywords_path))
            provenance = portable_provenance(build_provenance(args.command, argv, inputs, started))
            ordered = [
                {field: portable_text(row[field]) for field in fields}
                for row in rows
            ]
            if args.command == "match":
                skipped = sum(hash_set.skipped for hash_set in hash_sets)
                document = wrap_match(ordered, skipped, provenance)
            else:
                document = wrap_rows(ordered, provenance)
            staged.append(stage_json_document(json_dir, stem, document))
        publish_staged(staged)
        for _temporary, destination in staged:
            # The report is already on disk. A stderr encoding problem
            # must not turn that success into exit code 1.
            _emit(sys.stderr, str(portable_text(f"Wrote {destination}")))
    except UsageError as exc:
        _emit(sys.stderr, str(portable_text(f"error: {exc}")))
        policy_refusal = True
    except OSError as exc:
        _emit(sys.stderr, f"error: Cannot write output: {exc.strerror or exc}")
        write_failed = True
    except BaseException:
        # Ctrl-C during staging must still remove the temp files, then
        # propagate. discard_staged runs again in finally and is harmless.
        discard_staged(staged)
        raise
    else:
        policy_refusal = False
    finally:
        discard_staged(staged)

    errors = list(found.errors) + list(read_errors)
    for error in errors:
        _emit(sys.stderr, str(portable_text(f"error: {error}")))
    if policy_refusal:
        return 2
    if write_failed or errors:
        return 1
    return 0


def _run_carve(args: argparse.Namespace, argv: list[str] | None, started) -> int:
    """Run the carve command. The input image is never opened for writing."""

    reader = EvidenceReader()
    try:
        image = validate_file(args.file)
        types = parse_types(args.types)
        out_dir = prepare_carve_directory(args.out, image, force=args.force)
        csv_dir = Path(args.csv).expanduser().resolve() if args.csv else None
        json_dir = Path(args.json).expanduser().resolve() if args.json else None
        if csv_dir is not None:
            refuse_report_inside_input(csv_dir, image)
            csv_dir.mkdir(parents=True, exist_ok=True)
        if json_dir is not None:
            refuse_report_inside_input(json_dir, image)
            json_dir.mkdir(parents=True, exist_ok=True)
        rows = carve_image(
            image,
            out_dir,
            types,
            args.max_size,
            reader,
            force=args.force,
        )
    except UsageError as exc:
        _emit(sys.stderr, str(portable_text(f"error: {exc}")))
        if reader.atime_warning:
            _emit(sys.stderr, str(portable_text(reader.atime_warning)))
        return 2
    except OSError as exc:
        _emit(sys.stderr, f"error: {exc.strerror or exc}")
        if reader.atime_warning:
            _emit(sys.stderr, str(portable_text(reader.atime_warning)))
        return 1

    if reader.atime_warning:
        _emit(sys.stderr, str(portable_text(reader.atime_warning)))
    try:
        if rows:
            write_console(rows, CARVE_FIELDS)
        else:
            print("No files carved.")
        print()
        print(carve_summary(rows))
        sys.stdout.flush()
    except OSError as exc:
        if not _closed_stdout(exc):
            raise
        _silence_stdout()

    staged: list[tuple[Path, Path]] = []
    try:
        if csv_dir is not None:
            refuse_output_alias(csv_dir / "carve.csv", [image])
            staged.append(stage_csv(csv_dir, "carve", rows, CARVE_FIELDS))
        if json_dir is not None:
            refuse_output_alias(json_dir / "carve.json", [image])
            provenance = portable_provenance(build_provenance("carve", argv, [str(image)], started))
            ordered = [
                {field: portable_text(row[field]) for field in CARVE_FIELDS}
                for row in rows
            ]
            staged.append(stage_json_document(json_dir, "carve", wrap_rows(ordered, provenance)))
        publish_staged(staged)
        for _temporary, destination in staged:
            _emit(sys.stderr, str(portable_text(f"Wrote {destination}")))
    except UsageError as exc:
        _emit(sys.stderr, str(portable_text(f"error: {exc}")))
        return 2
    except OSError as exc:
        _emit(sys.stderr, f"error: Cannot write output: {exc.strerror or exc}")
        return 1
    except BaseException:
        discard_staged(staged)
        raise
    finally:
        discard_staged(staged)
    return 0


def _run_report(args: argparse.Namespace) -> int:
    """Assemble a draft report. Input JSON and the case file stay read-only."""

    try:
        metadata, case_path = load_case(
            args.case_file,
            {
                "case_number": args.case_number or "",
                "examiner": args.examiner or "",
                "agency": args.agency or "",
                "date": args.date or "",
                "evidence": list(args.evidence or []),
            },
        )
        json_paths = collect_json_paths(args.files or [], args.directories or [], args.recursive)
        if case_path is not None:
            json_paths = [path for path in json_paths if path.resolve() != case_path]
            if not json_paths:
                raise UsageError("Provide at least one JSON report with -f or -d.")
        out_dir = None
        if args.out:
            out_dir = Path(args.out).expanduser().resolve()
            out_dir.mkdir(parents=True, exist_ok=True)
    except UsageError as exc:
        _emit(sys.stderr, str(portable_text(f"error: {exc}")))
        return 2
    except OSError as exc:
        _emit(sys.stderr, f"error: {exc.strerror or exc}")
        return 1

    reader = EvidenceReader()
    try:
        markdown = build_report(json_paths, metadata, reader)
    except UsageError as exc:
        _emit(sys.stderr, str(portable_text(f"error: {exc}")))
        return 2
    except OSError as exc:
        _emit(sys.stderr, f"error: {exc.strerror or exc}")
        return 1

    if reader.atime_warning:
        _emit(sys.stderr, str(portable_text(reader.atime_warning)))
    console_failed = False
    try:
        print(markdown, end="")
        sys.stdout.flush()
    except UnicodeEncodeError as exc:
        _emit(sys.stderr, f"error: Cannot encode output: {exc}")
        console_failed = True
    except OSError as exc:
        if not _closed_stdout(exc):
            raise
        _silence_stdout()

    if out_dir is None:
        return 1 if console_failed else 0

    staged: list[tuple[Path, Path]] = []
    try:
        protected = list(json_paths)
        if case_path is not None:
            protected.append(case_path)
        protected.extend(_evidence_paths_from_reports(json_paths, reader))
        refuse_output_alias(out_dir / "report.md", protected)
        staged.append(stage_text(out_dir, "report.md", markdown if markdown.endswith("\n") else markdown + "\n"))
        publish_staged(staged)
        for _temporary, destination in staged:
            _emit(sys.stderr, str(portable_text(f"Wrote {destination}")))
    except UsageError as exc:
        _emit(sys.stderr, str(portable_text(f"error: {exc}")))
        return 2
    except OSError as exc:
        _emit(sys.stderr, f"error: Cannot write output: {exc.strerror or exc}")
        return 1
    except BaseException:
        discard_staged(staged)
        raise
    finally:
        discard_staged(staged)
    return 1 if console_failed else 0


def _evidence_paths_from_reports(json_paths: list[Path], reader: EvidenceReader) -> list[Path]:
    """Return evidence paths named in the JSON reports, when those files exist."""

    found: list[Path] = []
    for path in json_paths:
        handle = reader.open_handle(path)
        try:
            raw = handle.read()
        finally:
            handle.close()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError):
            continue
        rows = []
        if isinstance(payload, list):
            rows = payload
        elif isinstance(payload, dict):
            rows = payload.get("Rows") or payload.get("Matches") or []
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            value = row.get("FullPath")
            if isinstance(value, str) and value:
                candidate = Path(value)
                if candidate.exists():
                    found.append(candidate)
    return found


def _emit(stream, message: str) -> None:
    """Write one diagnostic line without raising UnicodeEncodeError.

    ``portable_text`` already turns surrogate escapes into UTF-8. The
    stream itself may still be ASCII or another narrow encoding. Encoding
    with ``backslashreplace`` against that stream's encoding keeps the
    line printable. A report that was written successfully must not be
    reported as failed because this success line could not be encoded.
    """

    encoding = getattr(stream, "encoding", None) or "utf-8"
    safe = message.encode(encoding, "backslashreplace").decode(encoding, "replace")
    print(safe, file=stream)


def _closed_stdout(exc: OSError) -> bool:
    """True when stdout failed because the reader closed the pipe."""

    if isinstance(exc, BrokenPipeError):
        return True
    return exc.errno in {errno.EPIPE, errno.EINVAL}


def _silence_stdout() -> None:
    """Replace stdout so a closed pipe does not raise again at shutdown."""

    try:
        sys.stdout.close()
    except OSError:
        pass
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(fd, 1)
    finally:
        os.close(fd)


def console_main() -> None:
    """Entry point for the ``forensicslab`` console script."""

    sys.exit(main())
