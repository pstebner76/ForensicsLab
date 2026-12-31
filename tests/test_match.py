"""Known-hash tests. Fixtures are the published ``abc`` digests, not malware."""

from forensicslab.cli import main
from forensicslab.hashsets import classify_hash, load_hash_set

from tests.vectors import ABC, ABC_MD5, ABC_SHA1, ABC_SHA256


def test_hash_type_comes_from_length_and_ignores_case():
    assert classify_hash(ABC_MD5.upper()) == ("MD5", ABC_MD5)
    assert classify_hash(ABC_SHA1) == ("SHA1", ABC_SHA1)
    assert classify_hash(ABC_SHA256) == ("SHA256", ABC_SHA256)
    assert classify_hash("not-a-hash") is None


def test_plain_md5sum_and_csv_sets_load(tmp_path):
    plain = tmp_path / "plain.txt"
    plain.write_text(f"# comment\n{ABC_SHA256.upper()}\n", encoding="utf-8")
    summed = tmp_path / "sums.txt"
    summed.write_text(f"{ABC_MD5}  abc.txt\n", encoding="utf-8")
    table = tmp_path / "nsrl.csv"
    table.write_text(
        "SHA-1,MD5,FileName\n"
        f"{ABC_SHA1},{ABC_MD5},abc.txt\n",
        encoding="utf-8",
    )
    assert load_hash_set(plain, "known-good").hashes[ABC_SHA256] == "SHA256"
    assert load_hash_set(summed, "known-bad").hashes[ABC_MD5] == "MD5"
    loaded = load_hash_set(table, "known-good").hashes
    assert loaded[ABC_SHA1] == "SHA1"
    assert loaded[ABC_MD5] == "MD5"


def test_known_bad_match_stands_out_in_the_summary(tmp_path, capsys):
    evidence = tmp_path / "abc.txt"
    evidence.write_bytes(ABC)
    good = tmp_path / "good.txt"
    bad = tmp_path / "bad.txt"
    good.write_text("0" * 64 + "\n", encoding="utf-8")
    bad.write_text(f"{ABC_SHA256.upper()}  abc.txt\n", encoding="utf-8")
    code = main(
        [
            "match",
            "-f",
            str(evidence),
            "--good",
            str(good),
            "--bad",
            str(bad),
            "--csv",
            str(tmp_path / "out"),
        ]
    )
    assert code == 0
    output = capsys.readouterr().out
    assert "SetKind: known-bad" in output
    assert "SetName: " + str(bad.resolve()) in output
    assert "Hash: " + ABC_SHA256 in output
    assert "KNOWN-BAD matches: 1" in output
    assert "Known-good matches: 0" in output
    csv_text = (tmp_path / "out" / "match.csv").read_text(encoding="utf-8-sig")
    assert csv_text.splitlines()[0] == "FullPath,FileName,Size,HashType,Hash,SetName,SetKind"
    assert "known-bad" in csv_text


def test_match_requires_a_hash_set(tmp_path, capsys):
    target = tmp_path / "abc.txt"
    target.write_bytes(ABC)
    assert main(["match", "-f", str(target)]) == 2
    assert "hash set" in capsys.readouterr().err


def test_unmatched_file_prints_no_matches(tmp_path, capsys):
    target = tmp_path / "abc.txt"
    target.write_bytes(ABC)
    good = tmp_path / "good.txt"
    good.write_text(ABC_MD5 + "\n", encoding="utf-8")
    other = tmp_path / "other.txt"
    other.write_bytes(b"xyz")
    assert main(["match", "-f", str(other), "--good", str(good)]) == 0
    output = capsys.readouterr().out
    assert "No matches." in output
    assert "Files hashed: 1" in output
    assert "KNOWN-BAD matches: 0" in output
