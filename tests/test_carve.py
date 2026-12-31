"""Carving tests. Images are small synthetic byte strings, not real photos."""

import hashlib
import io
import zipfile

from forensicslab.carve import carve_image, prepare_carve_directory
from forensicslab.cli import main
from forensicslab.evidence import EvidenceReader, UsageError

import pytest

JPEG = b"\xff\xd8\xff\xe0" + b"jpeg-bytes" + b"\xff\xd9"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00\x00\x00\x00IEND\xaeB`\x82"
GIF = b"GIF89a" + b"\x01\x02\x03" + b"\x3b"
PDF = b"%PDF-1.4\n1 0 obj\n%%EOF\n"


def _zip_bytes() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr("hello.txt", "hello")
    return buffer.getvalue()


def _embed(tmp_path, payload: bytes, offset: int) -> tuple:
    image = tmp_path / "disk.dd"
    image.write_bytes(b"\x00" * offset + payload + b"\xff" * 16)
    return image, offset


def test_carve_jpeg_at_known_offset(tmp_path):
    image, offset = _embed(tmp_path, JPEG, 40)
    before = image.read_bytes()
    out = tmp_path / "carved"
    out.mkdir()
    rows = carve_image(image, out, ["JPEG"], None, EvidenceReader())
    assert len(rows) == 1
    row = rows[0]
    assert row["StartOffset"] == offset
    assert row["StartOffsetHex"] == f"0x{offset:08X}"
    assert row["OutputName"] == f"jpg_{offset:08X}.jpg"
    assert row["Ended"] == "footer found"
    assert row["Size"] == len(JPEG)
    carved = (out / row["OutputName"]).read_bytes()
    assert carved == JPEG
    assert row["MD5"] == hashlib.md5(JPEG).hexdigest()
    assert row["SHA256"] == hashlib.sha256(JPEG).hexdigest()
    assert image.read_bytes() == before


def test_carve_png_pdf_gif_and_zip(tmp_path):
    payload = b"...." + PNG + b"...." + PDF + b"...." + GIF + b"...." + _zip_bytes()
    image = tmp_path / "disk.dd"
    image.write_bytes(payload)
    out = tmp_path / "carved"
    out.mkdir()
    rows = carve_image(image, out, ["PNG", "PDF", "GIF", "ZIP"], None, EvidenceReader())
    types = [row["Type"] for row in rows]
    assert types == ["PNG", "PDF", "GIF", "ZIP"]
    assert all(row["Ended"] == "footer found" for row in rows)
    assert (out / rows[0]["OutputName"]).read_bytes() == PNG
    assert (out / rows[3]["OutputName"]).read_bytes().startswith(b"PK\x03\x04")


def test_header_straddling_a_chunk_boundary(tmp_path):
    # JPEG magic is 3 bytes. Start it one byte before a 16-byte boundary.
    offset = 15
    image, _ = _embed(tmp_path, JPEG, offset)
    out = tmp_path / "carved"
    out.mkdir()
    rows = carve_image(image, out, ["JPEG"], None, EvidenceReader(chunk_size=16))
    assert len(rows) == 1
    assert rows[0]["StartOffset"] == offset
    assert (out / rows[0]["OutputName"]).read_bytes() == JPEG


def test_truncated_jpeg_hits_the_size_cap(tmp_path):
    truncated = b"\xff\xd8\xff\xe0" + b"x" * 40
    image = tmp_path / "disk.dd"
    image.write_bytes(truncated)
    out = tmp_path / "carved"
    out.mkdir()
    rows = carve_image(image, out, ["JPEG"], 20, EvidenceReader())
    assert len(rows) == 1
    assert rows[0]["Ended"] == "size cap hit"
    assert rows[0]["Size"] == 20
    assert (out / rows[0]["OutputName"]).read_bytes() == truncated[:20]


def test_cli_writes_report_and_summary(tmp_path, capsys):
    image, offset = _embed(tmp_path, JPEG, 8)
    out = tmp_path / "carved"
    code = main(["carve", "-f", str(image), "--out", str(out), "--csv", str(out)])
    assert code == 0
    captured = capsys.readouterr().out
    assert f"StartOffset: {offset}" in captured
    assert "JPEG: 1" in captured
    csv_text = (out / "carve.csv").read_text(encoding="utf-8-sig")
    assert csv_text.splitlines()[0].startswith("OutputName,Type,StartOffset")
    assert "footer found" in csv_text


def test_nonempty_output_directory_is_refused(tmp_path):
    out = tmp_path / "carved"
    out.mkdir()
    (out / "old.txt").write_text("old", encoding="utf-8")
    with pytest.raises(UsageError, match="not empty"):
        prepare_carve_directory(str(out), tmp_path / "disk.dd", force=False)
    prepare_carve_directory(str(out), tmp_path / "disk.dd", force=True)


def test_empty_zip_is_carved(tmp_path):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w"):
        pass
    payload = buffer.getvalue()
    image = tmp_path / "disk.dd"
    image.write_bytes(b"xxxx" + payload)
    out = tmp_path / "carved"
    out.mkdir()
    rows = carve_image(image, out, ["ZIP"], None, EvidenceReader())
    assert len(rows) == 1
    assert rows[0]["StartOffset"] == 4
    assert (out / rows[0]["OutputName"]).read_bytes() == payload


def test_carve_refuses_to_replace_the_input_image(tmp_path):
    image = tmp_path / "jpg_00000000.jpg"
    image.write_bytes(JPEG)
    before = image.read_bytes()
    with pytest.raises(UsageError, match="input image"):
        carve_image(image, tmp_path, ["JPEG"], None, EvidenceReader(), force=True)
    assert image.read_bytes() == before


def test_output_inside_the_input_path_is_refused(tmp_path):
    image = tmp_path / "disk.dd"
    image.write_bytes(JPEG)
    with pytest.raises(UsageError, match="inside the input path"):
        prepare_carve_directory(str(image / "carved"), image, force=False)
