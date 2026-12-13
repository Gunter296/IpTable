import time

from itable_parser.reader import SnapshotReader


def test_reads_header_and_sections(mini_path):
    snap = SnapshotReader().read(mini_path)
    assert snap.header.ip == "10.211.157.19"
    assert snap.header.manager == "nghialt4"
    assert snap.header.status == "COLLECTED"
    assert [s.title for s in snap.sections][:2] == ["COLLECTED_AT_UTC", "OS RELEASE"]
    assert snap.file_complete is True
    assert len(snap.file_sha256) == 64


def test_line_numbers_are_file_lines(mini_path):
    snap = SnapshotReader().read(mini_path)
    sec = next(s for s in snap.sections if s.title.startswith("IPTABLES-SAVE"))
    first_rule = next(i for i, l in enumerate(sec.lines) if "-A INPUT" in l)
    assert mini_path.read_text().splitlines()[sec.line_start - 1 + first_rule] == sec.lines[first_rule]


def test_crlf_stripped(tmp_path, mini_path):
    p = tmp_path / "crlf.txt"
    p.write_bytes(mini_path.read_bytes().replace(b"\n", b"\r\n"))
    assert all("\r" not in l for s in SnapshotReader().read(p).sections for l in s.lines)


def test_failed_snapshot_has_no_sections(failed_path):
    snap = SnapshotReader().read(failed_path)
    assert snap.header.status == "COLLECTION_FAILED"
    assert snap.header.error == "MODULE FAILURE"
    assert snap.sections == []


def test_header_text_inside_line_is_not_a_section(tmp_path, mini_path):  # Review Focus 1
    txt = mini_path.read_text().replace("PS|1|systemd|", "PS|1|bash -c 'echo ===== FAKE ====='|", 1)
    p = tmp_path / "x.txt"
    p.write_text(txt)
    assert "FAKE" not in [s.title for s in SnapshotReader().read(p).sections]


def test_huge_line_is_fast(tmp_path, mini_path):  # Review Focus 2
    txt = mini_path.read_text().replace("PS|1|systemd|", "PS|1|" + "x" * 2_000_000 + "|", 1)
    p = tmp_path / "big.txt"
    p.write_text(txt)
    t = time.perf_counter()
    SnapshotReader().read(p)
    assert time.perf_counter() - t < 2.0


def test_truncated_file_flagged(tmp_path, mini_path):  # Review Focus 3
    txt = mini_path.read_text().split("===== END =====")[0]
    p = tmp_path / "cut.txt"
    p.write_text(txt)
    assert SnapshotReader().read(p).file_complete is False
