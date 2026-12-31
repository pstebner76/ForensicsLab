"""Search tests. The fixtures are synthetic byte strings with known offsets."""

from forensicslab.cli import main
from forensicslab.evidence import EvidenceReader
from forensicslab.search import search_file


def test_ascii_and_utf16le_hits_at_known_offsets(tmp_path, capsys):
    ascii_hit = b"xxSECRETyy"
    utf16_hit = "Secret".encode("utf-16le")
    image = tmp_path / "disk.dd"
    image.write_bytes(b"\x00" * 10 + ascii_hit + b"\x00" * 8 + utf16_hit)
    assert main(["search", "-f", str(image), "-k", "secret"]) == 0
    output = capsys.readouterr().out
    assert "Offset: 12" in output
    assert "Encoding: utf-8" in output
    assert "Encoding: utf-16le" in output
    assert "secret [utf-8]: 1" in output
    assert "secret [utf-16le]: 1" in output


def test_hit_straddling_a_chunk_boundary(tmp_path):
    # "secret" starts two bytes before a 16-byte boundary.
    image = tmp_path / "disk.dd"
    image.write_bytes(b"A" * 14 + b"secret" + b"B" * 8)
    rows = search_file(
        image,
        EvidenceReader(chunk_size=16),
        ["secret"],
        encodings=["utf-8"],
        case_sensitive=True,
        regex=False,
        sector_size=512,
    )
    assert len(rows) == 1
    assert rows[0]["Offset"] == 14


def test_case_sensitive_flag_rejects_different_case(tmp_path, capsys):
    image = tmp_path / "disk.dd"
    image.write_bytes(b"xxSecret")
    assert main(["search", "-f", str(image), "-k", "secret", "--case-sensitive"]) == 0
    assert "No hits." in capsys.readouterr().out
    assert main(["search", "-f", str(image), "-k", "Secret", "--case-sensitive"]) == 0
    assert "Offset: 2" in capsys.readouterr().out


def test_keywords_file_ignores_comments(tmp_path, capsys):
    image = tmp_path / "disk.dd"
    image.write_bytes(b"alpha beta")
    keywords = tmp_path / "keywords.txt"
    keywords.write_text("# comment\n\nalpha\n", encoding="utf-8")
    assert main(["search", "-f", str(image), "--keywords-file", str(keywords)]) == 0
    output = capsys.readouterr().out
    assert "Keyword: alpha" in output
    assert "beta" not in output.split("Preview:")[0]


def test_sector_math_uses_the_sector_size(tmp_path, capsys):
    image = tmp_path / "disk.dd"
    image.write_bytes(b"\x00" * 1024 + b"hit")
    assert main(["search", "-f", str(image), "-k", "hit", "--sector-size", "512"]) == 0
    output = capsys.readouterr().out
    assert "Offset: 1024" in output
    assert "Sector: 2" in output
    assert main(["search", "-f", str(image), "-k", "hit", "--sector-size", "1024"]) == 0
    assert "Sector: 1" in capsys.readouterr().out


def test_keywords_file_cannot_be_overwritten_by_the_report(tmp_path, capsys):
    image = tmp_path / "disk.dd"
    image.write_bytes(b"secret")
    output = tmp_path / "out"
    output.mkdir()
    keywords = output / "search.csv"
    keywords.write_text("secret\n", encoding="utf-8")
    code = main(
        ["search", "-f", str(image), "--keywords-file", str(keywords), "--csv", str(output)]
    )
    assert code == 2
    assert "Refusing to overwrite input file" in capsys.readouterr().err
    assert keywords.read_text(encoding="utf-8") == "secret\n"


def test_bad_sector_size_and_invalid_regex_exit_2(tmp_path, capsys):
    image = tmp_path / "disk.dd"
    image.write_bytes(b"secret")
    assert main(["search", "-f", str(image), "-k", "secret", "--sector-size", "0"]) == 2
    err = capsys.readouterr().err
    assert "sector-size" in err
    assert "Traceback" not in err
    assert main(["search", "-f", str(image), "-k", "(", "--regex"]) == 2
    err = capsys.readouterr().err
    assert "error:" in err
    assert "Traceback" not in err


def test_invalid_regex_is_rejected_when_no_files_are_scanned(tmp_path, capsys):
    empty = tmp_path / "empty"
    empty.mkdir()
    assert main(["search", "-d", str(empty), "-k", "(", "--regex"]) == 2
    captured = capsys.readouterr()
    assert "error:" in captured.err
    assert "No hits." not in captured.out
    assert "Traceback" not in captured.err


def test_regex_anchors_do_not_match_internal_chunk_boundaries(tmp_path):
    image = tmp_path / "disk.dd"
    # Longer than the regex overlap, so an internal window edge is real.
    image.write_bytes(b"A" * 70000 + b"secret" + b"B" * 70000)
    reader = EvidenceReader(chunk_size=16)
    start_rows = search_file(
        image,
        reader,
        ["^secret"],
        encodings=["utf-8"],
        case_sensitive=True,
        regex=True,
        sector_size=512,
    )
    end_rows = search_file(
        image,
        reader,
        ["secret$"],
        encodings=["utf-8"],
        case_sensitive=True,
        regex=True,
        sector_size=512,
    )
    assert start_rows == []
    assert end_rows == []
    image.write_bytes(b"secret")
    assert search_file(
        image, reader, ["^secret$"], encodings=["utf-8"], case_sensitive=True, regex=True, sector_size=512
    )[0]["Offset"] == 0


def test_keywords_file_strips_a_utf8_bom(tmp_path, capsys):
    image = tmp_path / "disk.dd"
    image.write_bytes(b"alpha")
    keywords = tmp_path / "keywords.txt"
    keywords.write_bytes(b"\xef\xbb\xbfalpha\n")
    assert main(["search", "-f", str(image), "--keywords-file", str(keywords)]) == 0
    assert "Keyword: alpha" in capsys.readouterr().out


def test_summary_escapes_control_characters_in_keywords(tmp_path, capsys):
    image = tmp_path / "disk.dd"
    image.write_bytes(b"sec\x1bret")
    assert main(["search", "-f", str(image), "-k", "sec\x1bret", "--case-sensitive"]) == 0
    output = capsys.readouterr().out
    summary = output.split("Hits:")[-1]
    assert "\x1b" not in summary
    assert "\\x1b" in summary


def test_preview_escapes_control_characters(tmp_path, capsys):
    image = tmp_path / "disk.dd"
    image.write_bytes(b"aa\x1bsecret")
    assert main(["search", "-f", str(image), "-k", "secret"]) == 0
    output = capsys.readouterr().out
    assert "\x1b" not in output
    assert "\\x1b" in output
