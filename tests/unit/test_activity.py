"""Device history and per-account activity (task 4I.26), on synthetic hives only.

The 2026-11-29 review target was a storage drive used with several computers. A computer's
system drive records which USB drives were connected (``USBSTOR``), which volume each got
(``MountedDevices``) and which account's Explorer saw it (``MountPoints2``), and what each
account opened. These tests read made-up hives (``activity_hives.py``) and check every record
names its account and key, and that RegRipper's view (the second parser) is compared.
"""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
import uuid
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import activity_hives as h
import pytest
from account_hives import MACHINE, sam_hive, software_hive
from test_accounts import _ctx, _vol

from forensic_analyze import activity, findings, fsdetect
from forensic_analyze.api import Volume
from forensic_analyze.modules import users
from forensic_analyze.parsers import regf

TESTER = f"{MACHINE}-1001"
REPO = Path(__file__).resolve().parents[2]


def _iso(ft: int) -> str:
    out = regf.filetime(ft)
    assert out
    return out


def test_usb_devices_and_their_times() -> None:
    devs = activity.usb_devices(regf.Hive(h.system_hive()))
    assert [d.serial for d in devs] == [h.SERIAL, ""]  # the second has no serial of its own
    d = devs[0]
    assert (d.vendor, d.product, d.revision) == ("TestCo", "Portable_Disk", "1.00")
    assert d.friendly_name == "TestCo Portable Disk USB Device"
    assert d.times == {
        "first_install": _iso(h.T_INSTALL),
        "last_arrival": _iso(h.T_ARRIVE),
        "last_removal": _iso(h.T_REMOVE),
    }
    assert d.source.startswith("SYSTEM#ControlSet001\\Enum\\USBSTOR\\Disk&Ven_TestCo")


@pytest.mark.parametrize(
    ("instance", "serial"),
    [("0123ABC&0", "0123ABC"), ("7&2a6b6f0c&0&_&0", ""), ("AB&CD&1", "AB&CD"), ("XYZ", "XYZ")],
)
def test_serial_of_an_instance(instance: str, serial: str) -> None:
    assert activity.serial_of(instance) == serial


def test_mounted_devices() -> None:
    mounts = {m.name: m for m in activity.mounted_devices(regf.Hive(h.system_hive()))}
    c = mounts["\\DosDevices\\C:"]
    assert (c.kind, c.disk_signature, c.partition_offset) == ("mbr", "1A2B3C4D", 1048576)
    usb = mounts[f"\\??\\Volume{h.VOLUME}"]
    assert (usb.kind, usb.serial, usb.volume_guid) == ("usb", h.SERIAL, h.VOLUME)
    assert mounts["\\DosDevices\\E:"].drive_letter == "E:"
    gpt = mounts["\\??\\Volume{11111111-2222-3333-4444-555555555555}"]
    assert gpt.partition_guid == "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


def test_ntuser_records() -> None:
    nt = regf.Hive(h.ntuser_hive())
    assert [(e.value, e.when) for e in activity.mountpoints(nt)] == [
        (h.VOLUME, _iso(h.T_ARRIVE)),
        ("E", _iso(133_000_000_000_000_000)),
    ]
    recent = activity.recent_docs(nt)
    assert [(e.value, e.order) for e in recent] == [("holiday", 0), ("report.docx", 1)]
    assert recent[0].when == _iso(h.T_RUN) and recent[1].when is None  # only the newest
    assert [e.value for e in activity.typed_paths(nt)] == ["E:\\photos", "C:\\Temp"]
    (ua,) = activity.user_assist(nt)  # the session counter is left out
    assert ua.value == "C:\\Tools\\viewer.exe" and ua.when == _iso(h.T_RUN)
    assert ua.details == {"run_count": 3, "focus_count": 4, "focus_ms": 5000}


def test_shellbags_paths_and_times() -> None:
    bags = activity.shell_bags(regf.Hive(h.usrclass_hive()))
    assert [e.value for e in bags] == [
        "This PC",
        "This PC\\E:",
        "This PC\\E:\\photos",
        "This PC\\E:\\photos\\holiday 2024",
    ]
    # A key's last write is the time of its most recent entry: the folder opened inside it.
    assert bags[-1].when == _iso(h.T_RUN) and bags[-1].when_desc.startswith("BagMRU")


def _file_item(short: str, long: str, version: int) -> bytes:
    name = short.encode("ascii") + b"\0"
    name += b"\0" * (len(name) % 2)
    offset = {3: 20, 7: 38, 8: 42, 9: 46}[version]  # of the long name in the block
    body = bytes(offset - 8) + long.encode("utf-16-le") + b"\0\0"
    ext = struct.pack("<HHI", 8 + len(body) + 2, version, 0xBEEF0004) + body + b"\0\0"
    head = struct.pack("<BIIH", 0, 0, 0, 0x10) + name
    return struct.pack("<HB", 3 + len(head) + len(ext), 0x31) + head + ext


@pytest.mark.parametrize("version", [3, 7, 8, 9])
def test_long_names_in_each_extension_version(version: int) -> None:
    assert activity.shell_item_name(_file_item("LONGNA~1", "long name", version)) == "long name"


def test_shell_items_that_are_not_folders_say_what_they_are() -> None:
    unknown = struct.pack("<HBB", 20, 0x1F, 0) + uuid.UUID(int=7).bytes_le
    assert activity.shell_item_name(unknown).startswith("{00000000-")
    assert activity.shell_item_name(struct.pack("<HB", 3, 0x61)) == "(item type 0x61)"
    no_ext = struct.pack("<HB", 20, 0x31) + struct.pack("<BIIH", 0, 0, 0, 0x10) + b"DOCS\0\0"
    assert activity.shell_item_name(no_ext) == "DOCS"  # short name when there is no long one


def test_profile_folders_on_the_volume() -> None:
    assert users.profile_rel("C:\\Users\\kim") == "Users/kim"
    assert users.profile_rel("%SystemDrive%\\Users\\kim\\") == "Users/kim"
    assert users.profile_rel("\\\\server\\profiles\\kim") is None


# -- the users step ----------------------------------------------------------------------------


def _step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rr: dict[str, str] | None = None
) -> list[dict[str, Any]]:
    ctx = _ctx(tmp_path)
    hives = {
        "SAM": sam_hive(),
        "SOFTWARE": software_hive(),
        "SYSTEM": h.system_hive(),
        "NTUSER-1001.DAT": h.ntuser_hive(),
        "UsrClass-1001.dat": h.usrclass_hive(),
    }
    paths: list[str] = []

    def copy_out(c: Any, vol: Any, path: str, name: str) -> Path | None:
        paths.append(path)
        if name not in hives:
            return None
        p = c.workdir / f"records-v{vol.index}" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(hives[name])
        return p

    monkeypatch.setattr(users, "_copy_out", copy_out)
    if rr is None:
        monkeypatch.setattr(users.shutil, "which", lambda _n: None)
    else:
        monkeypatch.setattr(users, "_regripper", lambda _c, hive, plugin: rr.get(plugin))
    rows, _names = users.account_rows(ctx, _vol("windows_system"), Counter())
    assert "Users/tester/NTUSER.DAT" in paths
    assert "Users/tester/AppData/Local/Microsoft/Windows/UsrClass.dat" in paths
    return rows


def test_users_step_lists_devices_and_each_accounts_activity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = _step(tmp_path, monkeypatch)
    kinds = Counter(r["artifact_type"] for r in rows)
    assert kinds["usb_device"] == 2 and kinds["usb_device_time"] == 3
    assert kinds["mounted_device"] == 4
    assert kinds["account_mountpoint"] == 2 and kinds["recent_doc"] == 2
    assert kinds["typed_path"] == 2 and kinds["program_run"] == 1
    assert kinds["folder_browsed"] == 4
    dev = next(r for r in rows if r["artifact_type"] == "usb_device" and r.get("label"))
    assert dev["category"] == "system" and dev["label"] == h.SERIAL and "(PC-07)" in dev["message"]
    mp = next(r for r in rows if r["artifact_type"] == "account_mountpoint" and "{" in r["text"])
    assert mp["owner_sid"] == TESTER and mp["label"] == "tester"
    assert f"USB storage device serial number {h.SERIAL}" in mp["message"]
    assert json.loads(mp["text"])["usb_serial"] == h.SERIAL
    assert mp["source_record"].startswith("modules/users/records-v0/NTUSER-1001.DAT#Software")
    for r in rows:
        if r["category"] == "users" and r["artifact_type"] not in ("account", "computer_identity"):
            assert r["owner_sid"] == TESTER and "not say which person" in r["message"]
    (summary,) = [r for r in rows if r["artifact_type"] == "xval_summary"]
    assert "only one parser" in summary["message"] and "regripper" in summary["text"]


def _rr_texts() -> dict[str, str]:
    """RegRipper output in the plugins' own layout (checked against the real tool by
    tests/functional/test_accounts_regripper.sh)."""
    return {
        "usbstor": f"Disk&Ven_TestCo [x]\n  S/N: {h.SERIAL}&0 [x]\n  S/N: 7&2a6b6f0c&0&_&0 [x]\n",
        "mp2": f"Volumes:\n2024-01-17 21:20:00Z\n  {h.VOLUME}\n\nDrives:\nx - E\n",
        "recentdocs": "RecentDocs\n  1 = holiday\n  0 = report.docx\n\n"
        "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\.docx\n"
        "  0 = report.docx\n",
        "typedpaths": "url1     E:\\photos                     \nurl2     C:\\Temp\n",
        "userassist": "{CEBFF5CD}\n2024-05-12 15:06:40Z\n  C:\\Tools\\viewer.exe (3)\n",
        "shellbags": "x |a |b |c |d |e |My Computer [Desktop\\0\\]\n"
        "x |a |b |c |d |e |My Computer\\E:\\ [Desktop\\0\\0\\]\n"
        "x |a |b |c |d |e |My Computer\\E:\\photos [Desktop\\0\\0\\0\\]\n"
        "x |a |b |c |d |e |My Computer\\E:\\photos\\holiday 2024 [Desktop\\0\\0\\0\\0\\]\n",
    }


def test_regripper_agrees_on_every_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    rows = _step(tmp_path, monkeypatch, _rr_texts())
    status = Counter(
        r["xval_status"] for r in rows if r.get("xval_status") and r["category"] != "xval"
    )
    # Agree: the volume mount point, 2 recent files, 2 typed paths, 1 program, 3 folders (the
    # root folder is named differently by the two and not compared), and the USB device with a
    # serial. The "E" drive-letter mount point is one RegRipper's mp2 lists apart from volumes.
    assert status == {"agree": 1 + 2 + 2 + 1 + 3 + 1, "single_source": 1}
    (summary,) = [r for r in rows if r["artifact_type"] == "xval_summary"]
    assert "by airlock, regripper" in summary["message"] and "0 disagree" in summary["message"]


def test_a_regripper_difference_is_shown_not_resolved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rr = _rr_texts()
    rr["typedpaths"] = rr["typedpaths"].replace("E:\\photos", "E:\\other")
    rr["userassist"] = rr["userassist"].replace("(3)", "(4)")
    rows = _step(tmp_path, monkeypatch, rr)
    bad = [r for r in rows if r.get("xval_status") == "disagree" and r["category"] != "xval"]
    assert sorted(r["artifact_type"] for r in bad) == ["program_run", "typed_path"]
    dis = [r for r in rows if r["artifact_type"] == "xval_disagreement"]
    assert len(dis) == 2 and all(r.get("owner_sid") == TESTER for r in dis)


@pytest.mark.skipif(shutil.which("fsstat") is None, reason="The Sleuth Kit is not installed")
def test_volume_serial_as_shortcuts_record_it(tmp_path: Path) -> None:
    if shutil.which("zstd") is None:
        pytest.skip("zstd is not installed")
    img = tmp_path / "ntfs.img"
    with img.open("wb") as out:
        subprocess.run(
            ["zstd", "-dc", str(REPO / "tests/fixtures/ntfs-basic.img.zst")], stdout=out, check=True
        )
    ctx = SimpleNamespace(
        target=SimpleNamespace(path=img),
        tool=fsdetect._default_tool,
        tool_version=lambda _t: "4.12.1",
    )
    (row,) = users.volume_identity_rows(ctx, Volume(0, 0, img.stat().st_size, "ntfs", ""))
    assert row["label"] == "5E6F7081" and "1A2B3C4D5E6F7081" in row["message"]
    assert "5E6F-7081" in row["message"]
    full = {**row, "finding_id": "F-000001", "run_id": "R-20261130T120000Z-abcdef",
            "evidence_id": "E-1", "evidence_sha256": "0" * 64}  # fmt: skip
    assert findings.validate_row(full) == []
