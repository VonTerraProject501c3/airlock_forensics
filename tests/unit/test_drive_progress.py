"""Progress for whole-drive reads (task 4J.1).

On the 2026-12-01 run the closing hash of a 5 TB drive took 9 hours and printed one line
("Hashing /dev/sdb ... This can take a while."), so the analyst could not tell slow from stuck.
Every whole-drive read now says first how long it takes, then how far it is, how fast and how
long is left.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from airlock_common import hashing, proc
from forensic_analyze import mode, progress, runner, target, tracer


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def test_bytes_are_shown_with_speed_and_time_left(tmp_path: Path) -> None:
    said: list[str] = []
    clock = Clock()
    rec = tmp_path / "logs" / "progress.json"
    t = progress.Tracker("Hashing the drive", said.append, rec, clock=clock)
    total = 5_000_000_000_000
    t.update(0, total, "bytes")
    clock.t += 8000  # 8,000 s at 152 MB/s
    t.update(1_216_000_000_000, total, "bytes")
    (line,) = said
    assert line.strip() == (
        "Hashing the drive: 1.22 TB of 5.00 TB (24%), 152 MB/s, about 6.9 h left"
    )
    saved = json.loads(rec.read_text(encoding="utf-8"))
    assert saved["unit"] == "bytes" and saved["done"] == 1_216_000_000_000
    assert progress.size_text(812e9) == "812 GB" and progress.size_text(4.2e6) == "4.20 MB"
    assert progress.size_text(111001) == "111 kB" and progress.size_text(999) == "999 bytes"
    assert progress.read_time_text(total, 150.0) == "about 9.3 h"


def test_progress_json_is_not_rewritten_for_every_block(tmp_path: Path) -> None:
    clock = Clock()
    rec = tmp_path / "progress.json"
    t = progress.Tracker("Hashing the drive", lambda _s: None, rec, clock=clock)
    t.update(4, 100, "bytes")
    rec.unlink()
    clock.t += 1
    t.update(8, 100, "bytes")
    assert not rec.exists()  # 1 s later: not saved again
    clock.t += progress.SAVE_EVERY_S
    t.update(12, 100, "bytes")
    assert rec.exists()


def test_restart_starts_a_new_phase(tmp_path: Path) -> None:
    said: list[str] = []
    clock = Clock()
    t = progress.Tracker("Copying the drive", said.append, None, clock=clock)
    t.update(100, 100, "bytes")
    t.restart("Checking the copy")
    clock.t += 40
    t.update(10, 100, "bytes")
    assert said[-1].strip().startswith("Checking the copy: 10 bytes of 100 bytes (10%)")


def test_hashing_reports_bytes_as_it_goes(tmp_path: Path) -> None:
    f = tmp_path / "drive.img"
    f.write_bytes(b"x" * (hashing.BLOCK * 2 + 10))
    seen: list[int] = []
    digests = hashing.hash_file(f, progress=seen.append)
    assert seen == [hashing.BLOCK, hashing.BLOCK * 2, hashing.BLOCK * 2 + 10]
    assert digests == hashing.hash_file(f)
    seen.clear()
    data = b"y" * (hashing.BLOCK + 5)
    res = runner.hash_tolerant(
        Path("/unused"), reader=lambda o, n: data[o : o + n], size=len(data), progress=seen.append
    )
    assert seen == [hashing.BLOCK, hashing.BLOCK + 5] and res["complete"]


def test_the_drive_hash_says_how_long_then_how_far(tmp_path: Path) -> None:
    f = tmp_path / "drive.img"
    f.write_bytes(b"z" * (hashing.BLOCK * 3))
    said: list[str] = []
    fake = SimpleNamespace(notify=said.append, run_dir=tmp_path)
    size = f.stat().st_size
    cand = target.Candidate(path=str(f), kind="image", name="drive.img", size_bytes=size)
    res = runner.Run._hash_drive(fake, cand, f"Hashing {f}.")  # type: ignore[arg-type]
    assert res["sha256"] == hashing.sha256_file(f)
    assert said[0].startswith(f"Hashing {f}. It reads all 13 MB of it: about a minute at 150")
    assert "Progress is shown every 30 seconds" in said[0]
    assert said[-1].strip().startswith("Hashing the drive: 13 MB of 13 MB (100%)")
    rec = json.loads((tmp_path / "logs" / "progress.json").read_text(encoding="utf-8"))
    assert rec["step"] == "Hashing the drive" and rec["done"] == rec["total"]


def test_every_whole_drive_hash_goes_through_the_progress_helper() -> None:
    src = Path(runner.__file__).read_text(encoding="utf-8")
    calls = src.count("_hash_or_error(")
    # The definition, and the one call inside _hash_drive: no hash of the drive without progress.
    assert calls == 2, calls
    assert src.count("self._hash_drive(") == 4  # first, once, after, and the resume check


def test_read_watch_counts_bytes_read_from_the_device(tmp_path: Path) -> None:
    dev = tmp_path / "sys" / "sdz"
    dev.mkdir(parents=True)
    stat = dev / "stat"

    def write(sectors: int) -> None:
        stat.write_text(f"10 0 {sectors} 0 0 0 0 0 0 0 0 0 0 0 0 0 0\n", encoding="ascii")

    write(1000)
    seen: list[int] = []
    w = tracer.ReadWatch("/dev/sdz", seen.append, every_s=0.01, sys_root=tmp_path / "sys")
    w.start()
    write(1000 + 2048)
    w._stop.wait(0.1)
    w.stop()
    assert seen and seen[-1] == 2048 * 512
    assert tracer.ReadWatch("/dev/none", seen.append, sys_root=tmp_path).start().read_bytes() == 0


def test_the_copy_check_is_announced_and_reports_progress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "src.img"
    src.write_bytes(b"A" * 8192)
    expected = hashing.hash_file(src)

    def fake(argv: list[str], **_kw: Any) -> proc.Result:
        Path(argv[3]).write_bytes(src.read_bytes())
        Path(argv[4]).write_text("# m\n0x0 + 1\n0x00000000  0x00002000  +\n")
        return proc.Result(list(argv), 0, "", "")

    monkeypatch.setattr(mode.proc, "which", lambda _n: "/usr/bin/ddrescue")
    said: list[str] = []
    checked: list[int] = []
    res = mode.acquire("ddrescue", str(src), tmp_path / "image", expected=expected, run=fake,
                       say=said.append, check_progress=checked.append)  # fmt: skip
    assert res.verified
    assert said == [mode.CHECK_COPY] and checked == [8192]
