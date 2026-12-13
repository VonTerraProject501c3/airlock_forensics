"""ClamAV loads its databases once per run, not once per batch (task 4I.17).

In the 2026-11-29 review hash triage ran for hours on a 5 TB drive: ``clamscan`` was started
for every batch of 256 files, and each start loads the signature databases (about 9 s and 1 GB
on the reference host). A stand-in ``clamscan`` here counts its starts: three batches start it
three times the old way and once through ``ClamStream``, with the same results.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from airlock_hashsets import scanners

FAKE = r"""
import sys, time
from pathlib import Path
starts = Path(sys.argv[1])
n = int(starts.read_text() or 0) if starts.exists() else 0
starts.write_text(str(n + 1))
time.sleep(0.2)  # "loading the databases"
listing = next(a.split("=", 1)[1] for a in sys.argv[2:] if a.startswith("--file-list="))
with open(listing) as fh:
    for line in fh:
        p = line.rstrip("\n")
        if not p:
            continue
        if "bad" in Path(p).name:
            print(f"{p}: Test.Sig-1 FOUND", flush=True)
        elif "broken" in Path(p).name:
            print(f"{p}: Can't read file ERROR", flush=True)
        else:
            print(f"{p}: OK", flush=True)
"""


def _runner(tmp_path: Path) -> Any:
    fake = tmp_path / "fake_clamscan.py"
    fake.write_text(FAKE, encoding="utf-8")
    starts = tmp_path / "starts"

    def run(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        assert argv[0] == "clamscan"
        cmd = [sys.executable, str(fake), str(starts), *argv[1:]]
        out = kw.get("stdout_path")
        if out:
            with open(out, "w", encoding="utf-8") as fh:
                cp = subprocess.run(cmd, stdout=fh, stderr=subprocess.PIPE, text=True, check=False)
            return subprocess.CompletedProcess(cmd, cp.returncode, "", cp.stderr)
        return subprocess.run(cmd, capture_output=True, text=True, check=False)

    return run, starts


@pytest.fixture
def files(tmp_path: Path, airlock_env: Path) -> list[Path]:
    del airlock_env
    folder = tmp_path / "pending"
    folder.mkdir()
    out = []
    for name in ("v0_1-128-1", "v0_2-128-1.bad", "v0_3-128-1", "v0_4-broken", "v0_5-128-1",
                 "v0_6-128-1"):  # fmt: skip
        p = folder / name
        p.write_text(name, encoding="ascii")
        out.append(p)
    return out


def test_one_clamscan_for_all_batches(tmp_path: Path, files: list[Path]) -> None:
    run, starts = _runner(tmp_path)
    db = tmp_path / "main.cvd"
    db.write_bytes(b"x")
    stream = scanners.ClamStream(
        run, [db], out_path=tmp_path / "out" / "clam.txt", read_dirs=[], max_mib=100, start_s=30
    )
    try:
        results = [stream.scan(files[i : i + 2]) for i in range(0, 6, 2)]
    finally:
        stream.close()
    assert starts.read_text() == "1"
    hits = {k: v for h, _e in results for k, v in h.items()}
    errors = {k: v for _h, e in results for k, v in e.items()}
    assert hits == {str(files[1]): ["Test.Sig-1"]}
    assert errors == {str(files[3]): "clamscan: Can't read file"}
    assert not stream.dir.exists()  # the FIFO folder is removed
    assert "v0_6-128-1: OK" in (tmp_path / "out" / "clam.txt").read_text(encoding="utf-8")


def test_the_old_way_starts_clamscan_per_batch(tmp_path: Path, files: list[Path]) -> None:
    run, starts = _runner(tmp_path)
    db = tmp_path / "main.cvd"
    db.write_bytes(b"x")
    for i in range(0, 6, 2):
        aliases = scanners.Aliases(files[i : i + 2], tmp_path / f"alias{i}")
        scanners.clamscan(run, aliases, [0, 1], [db], list_path=tmp_path / f"l{i}",
                          max_mib=100, timeout=30)  # fmt: skip
    assert starts.read_text() == "3"


def test_a_clamscan_that_dies_is_an_error_not_a_hang(tmp_path: Path, files: list[Path]) -> None:
    def dead(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(argv, 2, "", "LibClamAV Error: cannot load")

    with pytest.raises(scanners.ScanError, match="did not start"):
        scanners.ClamStream(dead, [tmp_path / "x.cvd"], out_path=tmp_path / "o.txt",
                            max_mib=1, start_s=5)  # fmt: skip
    with pytest.raises(scanners.ScanError, match="no ClamAV databases"):
        scanners.ClamStream(dead, [], out_path=tmp_path / "o.txt", max_mib=1)
