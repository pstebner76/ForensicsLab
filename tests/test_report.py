"""Report tests. Fixtures are small JSON documents with known facts."""

import hashlib
import json

from forensicslab.cli import main


def _write_json(path, payload):
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _provenance(tool, command):
    return {
        "Tool": tool,
        "Version": "0.1.0",
        "CommandLine": command,
        "StartedUtc": "2026-12-31T15:00:00Z",
        "StartedLocal": "2026-12-31T08:00:00-07:00",
        "EndedUtc": "2026-12-31T15:00:01Z",
        "EndedLocal": "2026-12-31T08:00:01-07:00",
        "HostOS": "Linux-test",
        "Inputs": ["/case/disk.dd"],
    }


def test_report_organizes_each_command_and_leaves_examiner_notes(tmp_path, capsys):
    reports = tmp_path / "json"
    reports.mkdir()
    _write_json(
        reports / "hash.json",
        {
            "Provenance": _provenance("hash", "forensicslab hash -f disk.dd"),
            "Rows": [
                {
                    "FullPath": "/case/disk.dd",
                    "FileName": "disk.dd",
                    "Size": 16,
                    "MD5": "a" * 32,
                    "SHA1": "b" * 40,
                    "SHA256": "c" * 64,
                }
            ],
        },
    )
    _write_json(
        reports / "triage.json",
        {
            "Provenance": _provenance("triage", "forensicslab triage -f disk.dd"),
            "Rows": [
                {
                    "FullPath": "/case/disk.dd",
                    "FileName": "disk.dd",
                    "Size": 16,
                    "ModifiedTimeUtc": "2026-12-31T00:00:00.000000000Z",
                    "AccessTimeUtc": "2026-12-31T00:00:00.000000000Z",
                    "MetadataChangeTimeUtc": "2026-12-31T00:00:00.000000000Z",
                    "CreationTimeUtc": "",
                }
            ],
        },
    )
    _write_json(
        reports / "entropy.json",
        {
            "Provenance": _provenance("entropy", "forensicslab entropy -f disk.dd"),
            "Rows": [
                {
                    "FullPath": "/case/disk.dd",
                    "FileName": "disk.dd",
                    "Size": 16,
                    "Entropy": 7.9,
                    "Band": "very-high",
                }
            ],
        },
    )
    _write_json(
        reports / "sig.json",
        {
            "Provenance": _provenance("sig", "forensicslab sig -f photo.txt"),
            "Rows": [
                {
                    "FullPath": "/case/photo.txt",
                    "FileName": "photo.txt",
                    "Size": 16,
                    "Extension": "txt",
                    "DetectedType": "JPEG",
                    "Mismatch": "yes",
                }
            ],
        },
    )
    _write_json(
        reports / "match.json",
        {
            "Provenance": _provenance("match", "forensicslab match -f disk.dd --bad bad.txt"),
            "SkippedLines": 0,
            "Matches": [
                {
                    "FullPath": "/case/disk.dd",
                    "FileName": "disk.dd",
                    "Size": 16,
                    "HashType": "SHA256",
                    "Hash": "c" * 64,
                    "SetName": "bad.txt",
                    "SetKind": "known-bad",
                }
            ],
        },
    )
    _write_json(
        reports / "carve.json",
        {
            "Provenance": _provenance("carve", "forensicslab carve -f disk.dd --out carved"),
            "Rows": [
                {
                    "OutputName": "jpg_00000008.jpg",
                    "Type": "JPEG",
                    "StartOffset": 8,
                    "StartOffsetHex": "0x00000008",
                    "EndOffset": 24,
                    "EndOffsetHex": "0x00000018",
                    "Size": 16,
                    "MD5": "d" * 32,
                    "SHA256": "e" * 64,
                    "Ended": "footer found",
                }
            ],
        },
    )
    _write_json(
        reports / "search.json",
        {
            "Provenance": _provenance("search", "forensicslab search -f disk.dd -k secret"),
            "Rows": [
                {
                    "FullPath": "/case/disk.dd",
                    "FileName": "disk.dd",
                    "Size": 16,
                    "Keyword": "secret",
                    "Encoding": "utf-8",
                    "Offset": 1024,
                    "OffsetHex": "0x00000400",
                    "Sector": 2,
                    "Preview": "xxsecret",
                }
            ],
        },
    )
    case = tmp_path / "case.txt"
    case.write_text(
        "Case number: 2026-001\nExaminer: Patrice\nAgency: Lab\nDate: 2026-12-31\n"
        "Evidence: ITEM-1 workstation image\n",
        encoding="utf-8",
    )
    output = tmp_path / "report"
    assert main(["report", "-d", str(reports), "--case-file", str(case), "--out", str(output)]) == 0
    text = (output / "report.md").read_text(encoding="utf-8")
    assert "2026\\-001" in text
    assert "ITEM\\-1 workstation image" in text
    assert "forensicslab hash \\-f disk\\.dd" in text
    assert "2026\\-12\\-31T15:00:00Z" in text
    assert "Mismatch" in text
    assert "known\\-bad" in text
    assert "jpg\\_00000008\\.jpg" in text
    assert "0x00000400" in text
    assert "TODO: image verification results" in text
    assert text.count("TODO: Examiner notes / interpretation") >= 7
    assert "malicious" not in text.lower()
    digest = hashlib.sha256((reports / "hash.json").read_bytes()).hexdigest()
    assert digest in text
    assert "Wrote" in capsys.readouterr().err


def test_generic_fallback_prints_unknown_fields(tmp_path, capsys):
    reports = tmp_path / "json"
    reports.mkdir()
    _write_json(reports / "future.json", [{"FullPath": "/case/a.bin", "Note": "recorded"}])
    assert main(["report", "-f", str(reports / "future.json")]) == 0
    text = capsys.readouterr().out
    assert "future findings" in text
    assert "recorded" in text
    assert "TODO: tool version" in text
    assert "TODO: command line" in text


def test_missing_metadata_becomes_todo_placeholders(tmp_path, capsys):
    report = tmp_path / "hash.json"
    _write_json(report, [{"FullPath": "/case/a.bin", "Size": 3, "SHA256": "c" * 64}])
    assert main(["report", "-f", str(report)]) == 0
    text = capsys.readouterr().out
    assert "TODO: case number" in text
    assert "TODO: examiner" in text
    assert "TODO: agency" in text
    assert "TODO: date" in text
    assert "TODO: evidence item IDs and descriptions" in text
    assert "TODO: timestamp" in text


def test_report_refuses_to_overwrite_an_input_json(tmp_path, capsys):
    output = tmp_path / "out"
    output.mkdir()
    source = output / "report.md"
    _write_json(source, [{"FullPath": "/case/a.bin"}])
    original = source.read_text(encoding="utf-8")
    code = main(["report", "-f", str(source), "--out", str(output)])
    assert code == 2
    assert "Refusing to overwrite input file" in capsys.readouterr().err
    assert source.read_text(encoding="utf-8") == original


def test_match_md5_is_not_labeled_sha256(tmp_path, capsys):
    report = tmp_path / "match.json"
    _write_json(
        report,
        {
            "Provenance": _provenance("match", "forensicslab match -f a.bin --bad bad.txt"),
            "SkippedLines": 2,
            "Matches": [
                {
                    "FullPath": "/case/a.bin",
                    "FileName": "a.bin",
                    "Size": 3,
                    "HashType": "MD5",
                    "Hash": "a" * 32,
                    "SetName": "bad.txt",
                    "SetKind": "known-bad",
                }
            ],
        },
    )
    assert main(["report", "-f", str(report)]) == 0
    text = capsys.readouterr().out
    integrity = text.split("## Evidence and integrity", 1)[1].split("## Tools used", 1)[0]
    assert "a" * 32 not in integrity
    assert "Malformed hash-set lines skipped: 2" in text


def test_report_refuses_to_overwrite_evidence_named_in_json(tmp_path, capsys):
    evidence = tmp_path / "report.md"
    evidence.write_bytes(b"evidence-bytes")
    report = tmp_path / "hash.json"
    _write_json(report, [{"FullPath": str(evidence), "Size": 14, "SHA256": "c" * 64}])
    code = main(["report", "-f", str(report), "--out", str(tmp_path)])
    assert code == 2
    assert "Refusing to overwrite input file" in capsys.readouterr().err
    assert evidence.read_bytes() == b"evidence-bytes"


def test_invalid_case_file_exits_2(tmp_path, capsys):
    report = tmp_path / "hash.json"
    _write_json(report, [{"FullPath": "/case/a.bin", "Size": 1, "SHA256": "c" * 64}])
    case = tmp_path / "case.json"
    case.write_bytes(b"\xff\xfe not utf-8")
    code = main(["report", "-f", str(report), "--case-file", str(case)])
    assert code == 2
    assert "error:" in capsys.readouterr().err


def test_report_escapes_markdown_and_control_characters(tmp_path, capsys):
    report = tmp_path / "hash.json"
    _write_json(
        report,
        [{"FullPath": "/case/a|b\x1b.txt", "Size": 1, "SHA256": "c" * 64}],
    )
    assert main(["report", "-f", str(report), "--case-number", "A|B"]) == 0
    text = capsys.readouterr().out
    assert "\x1b" not in text
    assert "\\x1b" in text
    assert "a\\|b" in text
    assert "A\\|B" in text
