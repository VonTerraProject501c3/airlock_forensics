"""What each volume is (task 4I.23): a Windows, Linux or macOS system volume, or storage.

The 2026-11-29 review target was a 5 TB storage drive: one NTFS volume, no registry hives, files
owned by accounts of several computers. Nothing in the run said so, and no step looked for the
records that name accounts. The role is decided from marker files found with ``ifind -n``.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from evidence_report import render
from forensic_analyze import fsdetect, runner

REPO = Path(__file__).resolve().parents[2]
WIN = ("Windows/System32/config/SYSTEM", "Windows/System32/config/SOFTWARE")


def _tool(present: set[str], calls: list[list[str]] | None = None) -> Any:
    """A Sleuth Kit stand-in: ``ifind -n`` finds the paths in ``present``, as the real one does."""

    def tool(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        if calls is not None:
            calls.append(argv)
        if argv[0] == "ifind":
            name = argv[argv.index("-n") + 1]
            out = "1234-128-1\n" if name in present else "File not found for inode lookup\n"
            return subprocess.CompletedProcess(argv, 0, out, "")
        return subprocess.CompletedProcess(argv, 1, "", "")

    return tool


@pytest.mark.parametrize(
    ("present", "role", "markers"),
    [
        (
            {*WIN, "Windows/System32/config/SAM"},
            "windows_system",
            ("Windows/System32/config/SAM", *sorted(WIN)),
        ),
        ({WIN[0]}, "storage", ()),  # one hive alone is not a system volume
        (
            {"etc/passwd", "usr/lib/os-release"},
            "linux_system",
            ("etc/passwd", "usr/lib/os-release"),
        ),
        (
            {"System/Library/CoreServices/SystemVersion.plist"},
            "macos_system",
            ("System/Library/CoreServices/SystemVersion.plist",),
        ),
        (set(), "storage", ()),
    ],
    ids=["windows", "one-hive", "linux", "macos", "storage"],
)
def test_role_from_markers(present: set[str], role: str, markers: tuple[str, ...]) -> None:
    calls: list[list[str]] = []
    got = fsdetect.volume_role("/dev/loop9", "raw", 2048, "ntfs", _tool(present, calls))
    assert got == (role, tuple(sorted(markers)))
    for c in calls:  # read-only lookups at the volume's offset, nothing else
        assert c[:5] == ["ifind", "-i", "raw", "-o", "2048"] and c[-1] == "/dev/loop9"


def test_a_volume_not_read_has_no_role() -> None:
    def boom(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        raise AssertionError(f"ran {argv}")

    assert fsdetect.volume_role("/x", "raw", 0, "unknown", boom) == ("unknown", ())
    assert fsdetect.volume_role("/x", "raw", 0, "bitlocker", boom) == ("unknown", ())


def test_detect_records_the_role(tmp_path: Path) -> None:
    disk = tmp_path / "vol.raw"
    disk.write_bytes(b"\0" * 4096)
    present = set(WIN)

    def tool(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if argv[0] == "ifind":
            return _tool(present)(argv, **kw)
        if argv[0] == "mmls":
            return subprocess.CompletedProcess(argv, 1, "", "")
        if "-t" in argv:
            return subprocess.CompletedProcess(argv, 0, "ntfs\n", "")
        return subprocess.CompletedProcess(argv, 0, "", "")

    (vol,) = fsdetect.detect(disk, tool=tool, workdir=tmp_path, size_bytes=4096)
    assert vol.role == "windows_system" and vol.role_markers == tuple(sorted(WIN))


def test_runs_recorded_before_roles_are_still_the_same_target() -> None:
    old = {
        "index": 0,
        "offset_bytes": 0,
        "size_bytes": 1,
        "fs_type": "ntfs",
        "label": "",
        "bitlocker": False,
    }
    now = {**old, "role": "storage", "role_markers": []}
    assert runner._same_volumes([now], [old])
    assert not runner._same_volumes([{**now, "size_bytes": 2}], [old])


def test_the_report_says_what_each_volume_is() -> None:
    text = render._volume_role({"role": "storage", "role_markers": []})
    assert text.startswith("storage volume (no operating system found)")
    assert "computers it was used with" in text
    win = render._volume_role({"role": "windows_system", "role_markers": list(WIN)})
    assert win.startswith("Windows system volume") and WIN[0] in win
    assert "before volume roles" in render._volume_role({})


# -- the real Sleuth Kit ---------------------------------------------------------------------

needs_tsk = pytest.mark.skipif(
    shutil.which("ifind") is None, reason="The Sleuth Kit is not installed"
)


@needs_tsk
def test_real_ifind_on_the_ntfs_fixture_is_case_blind_and_finds_no_system(tmp_path: Path) -> None:
    if shutil.which("zstd") is None:
        pytest.skip("zstd is not installed")
    img = tmp_path / "ntfs.img"
    with img.open("wb") as out:
        subprocess.run(
            ["zstd", "-dc", str(REPO / "tests/fixtures/ntfs-basic.img.zst")], stdout=out, check=True
        )
    run = fsdetect._default_tool
    sid = "S-1-5-21-1111111111-2222222222-3333333333-1001"
    assert fsdetect.path_exists(str(img), "raw", 0, f"$Recycle.Bin/{sid}/desktop.ini", run)
    # NTFS names compare without case, as on Windows: "config" and "CONFIG" are one folder.
    assert fsdetect.path_exists(str(img), "raw", 0, f"$RECYCLE.BIN/{sid}/DESKTOP.INI", run)
    assert not fsdetect.path_exists(str(img), "raw", 0, WIN[0], run)
    assert fsdetect.volume_role(str(img), "raw", 0, "ntfs", run) == ("storage", ())


@needs_tsk
@pytest.mark.parametrize(
    ("files", "role"),
    [
        (
            {"etc/passwd": "root:x:0:0::/root:/bin/sh\n", "etc/os-release": "ID=test\n"},
            "linux_system",
        ),
        ({"data/notes.txt": "nothing\n"}, "storage"),
    ],
    ids=["linux", "storage"],
)
def test_real_ifind_on_ext4(tmp_path: Path, files: dict[str, str], role: str) -> None:
    mke2fs = shutil.which("mke2fs", path="/usr/sbin:/sbin") or shutil.which("mke2fs")
    if mke2fs is None:
        pytest.skip("mke2fs is not installed")
    root = tmp_path / "root"
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="ascii")
    img = tmp_path / "ext4.img"
    subprocess.run(
        [mke2fs, "-q", "-t", "ext4", "-d", str(root), str(img), "8M"],
        check=True,
        capture_output=True,
    )
    got, _ = fsdetect.volume_role(str(img), "raw", 0, "ext4", fsdetect._default_tool)
    assert got == role
