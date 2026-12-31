"""Focused tests for the match and sig review fixes."""

import json

import pytest

from forensicslab.cli import main
from forensicslab.hashsets import load_hash_set
from forensicslab.output import portable_text
from forensicslab.signatures import sniff

from tests.vectors import ABC, ABC_SHA256


def test_match_report_cannot_overwrite_a_hash_set(tmp_path, capsys):
    evidence = tmp_path / "abc.txt"
    evidence.write_bytes(ABC)
    output = tmp_path / "out"
    output.mkdir()
    hash_set = output / "match.csv"
    original = ABC_SHA256 + "\n"
    hash_set.write_text(original, encoding="utf-8")
    code = main(["match", "-f", str(evidence), "--bad", str(hash_set), "--csv", str(output)])
    assert code == 2
    assert "Refusing to overwrite input file" in capsys.readouterr().err
    assert hash_set.read_text(encoding="utf-8") == original


def test_docm_extension_is_allowed_for_zip():
    from forensicslab.signatures import KNOWN_EXTENSIONS, mismatch_for

    detected, allowed = sniff(b"PK\x03\x04" + b"\x00" * 8)
    assert detected == "ZIP"
    assert "docm" in allowed
    assert "docm" in KNOWN_EXTENSIONS
    assert mismatch_for("docm", detected, allowed) == "no"
    assert mismatch_for("xlsm", detected, allowed) == "no"
    assert mismatch_for("pptm", detected, allowed) == "no"


def test_mz_without_pe_signature_is_dos(tmp_path, capsys):
    target = tmp_path / "old.com"
    target.write_bytes(b"MZ" + b"\x00" * 80)
    assert main(["sig", "-f", str(target)]) == 0
    output = capsys.readouterr().out
    assert "DetectedType: DOS" in output
    assert "Mismatch: no" in output


def test_mz_with_pe_signature_is_pe(tmp_path, capsys):
    header = bytearray(0x80)
    header[0:2] = b"MZ"
    header[0x3C:0x40] = (0x40).to_bytes(4, "little")
    header[0x40:0x44] = b"PE\0\0"
    target = tmp_path / "tool.exe"
    target.write_bytes(bytes(header))
    assert main(["sig", "-f", str(target)]) == 0
    output = capsys.readouterr().out
    assert "DetectedType: PE" in output
    assert "Mismatch: no" in output


def test_portable_text_escapes_terminal_controls():
    assert portable_text("photo\x1b[31m.jpg") == "photo\\x1b[31m.jpg"
    assert portable_text("a\x7fb") == "a\\x7fb"


def test_console_escapes_a_control_character_in_a_filename(tmp_path, capsys):
    target = tmp_path / "bad\x1bname.txt"
    try:
        target.write_bytes(ABC)
    except OSError:
        pytest.skip("this filesystem rejects control characters in filenames")
    assert main(["hash", "-f", str(target)]) == 0
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "\\x1b" in output


def test_malformed_hash_lines_are_counted(tmp_path, capsys):
    evidence = tmp_path / "abc.txt"
    evidence.write_bytes(ABC)
    hash_set = tmp_path / "set.txt"
    hash_set.write_text(
        f"{ABC_SHA256}\nnot-a-digest\nalso-bad\n",
        encoding="utf-8",
    )
    loaded = load_hash_set(hash_set, "known-bad")
    assert loaded.skipped == 2
    assert loaded.skipped_lines == (2, 3)
    code = main(
        ["match", "-f", str(evidence), "--bad", str(hash_set), "--json", str(tmp_path / "out")]
    )
    assert code == 0
    err = capsys.readouterr().err
    assert "skipped 2 malformed hash-set lines" in err
    assert ":2" in err
    payload = json.loads((tmp_path / "out" / "match.json").read_text(encoding="utf-8"))
    assert payload["Provenance"]["Tool"] == "match"
    assert payload["SkippedLines"] == 2
    assert payload["Matches"][0]["Hash"] == ABC_SHA256


def test_csv_hash_set_allows_comment_lines_before_the_header(tmp_path):
    table = tmp_path / "nsrl.csv"
    table.write_text(
        "# exported subset\nSHA-256,FileName\n" + ABC_SHA256 + ",abc.txt\n",
        encoding="utf-8",
    )
    loaded = load_hash_set(table, "known-good")
    assert loaded.hashes[ABC_SHA256] == "SHA256"


def test_hash_set_name_is_the_resolved_path(tmp_path):
    first = tmp_path / "one"
    second = tmp_path / "two"
    first.mkdir()
    second.mkdir()
    (first / "set.txt").write_text(ABC_SHA256 + "\n", encoding="utf-8")
    (second / "set.txt").write_text(ABC_SHA256 + "\n", encoding="utf-8")
    left = load_hash_set(first / "set.txt", "known-good")
    right = load_hash_set(second / "set.txt", "known-bad")
    assert left.name != right.name
    assert left.name == str((first / "set.txt").resolve())


def test_sig_report_includes_size(tmp_path, capsys):
    target = tmp_path / "abc.txt"
    target.write_bytes(ABC)
    assert main(["sig", "-f", str(target)]) == 0
    assert "Size: 3" in capsys.readouterr().out


def test_console_unicode_error_returns_exit_1(tmp_path, monkeypatch, capsys):
    target = tmp_path / "abc.txt"
    target.write_bytes(ABC)

    def boom(*_args, **_kwargs):
        raise UnicodeEncodeError("utf-8", "x", 0, 1, "boom")

    monkeypatch.setattr("forensicslab.cli.write_console", boom)
    assert main(["hash", "-f", str(target)]) == 1
    assert "Cannot encode output" in capsys.readouterr().err


def test_early_usage_error_uses_safe_emit(tmp_path, monkeypatch, capsys):
    seen = []

    def capture(stream, message):
        seen.append(message)

    monkeypatch.setattr("forensicslab.cli._emit", capture)
    assert main(["hash"]) == 2
    assert seen
    assert "at least one" in seen[0]
