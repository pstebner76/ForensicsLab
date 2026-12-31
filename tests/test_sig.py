"""Signature tests use tiny generated headers, not real documents or images."""

import zipfile

from forensicslab.cli import main
from forensicslab.signatures import mismatch_for, sniff


JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 12
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 8


def test_sniff_jpeg_and_unknown():
    assert sniff(JPEG)[0] == "JPEG"
    assert sniff(b"not a known header")[0] == "unknown"


def test_docx_extension_matches_zip_bytes():
    detected, allowed = sniff(b"PK\x03\x04" + b"\x00" * 8)
    assert detected == "ZIP"
    assert mismatch_for("docx", detected, allowed) == "no"
    assert mismatch_for("txt", detected, allowed) == "yes"


def test_jpeg_named_txt_is_a_mismatch(tmp_path, capsys):
    disguised = tmp_path / "photo.txt"
    disguised.write_bytes(JPEG)
    honest = tmp_path / "photo.jpg"
    honest.write_bytes(JPEG)
    assert main(["sig", "-f", str(disguised), "-f", str(honest)]) == 0
    output = capsys.readouterr().out
    blocks = [block for block in output.split("\n\n") if block.startswith("FullPath:")]
    by_name = {}
    for block in blocks:
        fields = dict(line.split(": ", 1) for line in block.splitlines())
        by_name[fields["FileName"]] = fields
    assert by_name["photo.txt"]["DetectedType"] == "JPEG"
    assert by_name["photo.txt"]["Mismatch"] == "yes"
    assert by_name["photo.jpg"]["DetectedType"] == "JPEG"
    assert by_name["photo.jpg"]["Mismatch"] == "no"
    assert "Files checked: 2" in output
    assert "Mismatches: 1" in output


def test_jpg_extension_with_text_bytes_is_a_mismatch(tmp_path, capsys):
    target = tmp_path / "notes.jpg"
    target.write_bytes(b"this is not a jpeg")
    assert main(["sig", "-f", str(target)]) == 0
    output = capsys.readouterr().out
    assert "DetectedType: unknown" in output
    assert "Mismatch: yes" in output


def test_generated_docx_zip_is_not_a_mismatch(tmp_path, capsys):
    target = tmp_path / "letter.docx"
    with zipfile.ZipFile(target, "w") as archive:
        archive.writestr("word/document.xml", "<w:document/>")
    assert main(["sig", "-f", str(target), "--csv", str(tmp_path / "out")]) == 0
    output = capsys.readouterr().out
    assert "DetectedType: ZIP" in output
    assert "Mismatch: no" in output
    csv_text = (tmp_path / "out" / "sig.csv").read_text(encoding="utf-8-sig")
    assert csv_text.splitlines()[0] == "FullPath,FileName,Size,Extension,DetectedType,Mismatch"
    assert "letter.docx" in csv_text


def test_png_header_is_recognized(tmp_path, capsys):
    target = tmp_path / "icon.png"
    target.write_bytes(PNG)
    assert main(["sig", "-f", str(target)]) == 0
    assert "DetectedType: PNG" in capsys.readouterr().out
