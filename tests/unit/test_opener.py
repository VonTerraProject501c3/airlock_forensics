"""Open the file behind a finding (4H.14): which files may be opened, and the viewer's sandbox.

The copy itself (from the target by inode, checked, recorded, re-signed) is tested on a real
run in tests/functional/test_open_file.sh.
"""

from __future__ import annotations

import dataclasses
import os
import pwd
from pathlib import Path

import pytest

from forensic_analyze import opener

BASE = opener.FileInfo(
    finding_id="F-000012",
    evidence_id="E1",
    path="/Users/a/notes.txt",
    filename="notes.txt",
    volume_index=0,
    inode="64-128-1",
    inode_ref="v0:64-1",
    sha256="a" * 64,
    md5="",
    size_bytes=10,
    sensitive_flag=None,
    carved_path="",
)


def _info(**kw) -> opener.FileInfo:
    return dataclasses.replace(BASE, **kw)


def test_unflagged_hashed_files_may_be_opened() -> None:
    opener.check_openable(BASE)
    opener.check_openable(_info(filename="photo.jpg", path="/p/photo.jpg", sensitive_flag=0))
    opener.check_openable(_info(sha256="", md5="b" * 32))


@pytest.mark.parametrize(
    ("info", "why"),
    [
        (_info(filename="x.jpg", path="/x.jpg", sensitive_flag=1), "screening flagged"),
        (_info(filename="x.txt", sensitive_flag=1), "screening flagged"),
        (_info(filename="x.png", path="/x.png", sensitive_flag=None), "did not clear"),
        (_info(filename="x.mp4", path="/x.mp4", sensitive_flag=None), "did not clear"),
        (_info(sha256="", md5=""), "did not hash this file"),
    ],
)
def test_flagged_unscreened_or_unhashed_files_are_refused(info, why: str) -> None:
    with pytest.raises(opener.OpenRefused, match=why):
        opener.check_openable(info)


def test_copy_names_cannot_leave_the_scratch_folder() -> None:
    assert opener.safe_name(_info(filename="../../etc/passwd")) == "F-000012_passwd"
    assert opener.safe_name(_info(filename="a b\nc.TXT")) == "F-000012_a_b_c.txt"
    assert opener.safe_name(_info(filename="")) == "F-000012_file.txt"  # suffix from the path
    assert "/" not in opener.safe_name(_info(filename="x/y.weird-ext-too-long"))


def test_each_kind_gets_its_viewer_and_office_files_become_pdf(tmp_path: Path) -> None:
    assert opener.viewer_argv(tmp_path / "a.png")[0] == "eog"
    pdf = tmp_path / "F-000001_r.PDF"
    assert opener.viewer_argv(pdf) == ["eog", "--new-instance", str(tmp_path / "pages")]
    prep = opener.prepare_argvs(pdf)
    assert [p[0] for p in prep] == ["mkdir", "pdftoppm"]
    assert prep[1][prep[1].index("-l") + 1] == str(opener.MAX_PAGES) and prep[1][-2] == str(pdf)
    assert opener.viewer_argv(tmp_path / "a.mp4")[0] == "totem"
    assert opener.viewer_argv(tmp_path / "a.log")[0] == "gnome-text-editor"
    doc = tmp_path / "F-000001_letter.docx"
    assert opener.viewer_argv(doc) == ["eog", "--new-instance", str(tmp_path / "pages")]
    conv, _mkdir, render = opener.prepare_argvs(doc)
    assert conv[0] == "soffice" and "--headless" in conv
    assert conv[-1] == str(doc) and conv[conv.index("--outdir") + 1] == str(tmp_path)
    assert render[-2] == str(tmp_path / "F-000001_letter.pdf"), "pages of the converted PDF"
    assert opener.prepare_argvs(tmp_path / "a.txt") == []
    with pytest.raises(opener.OpenRefused, match="no viewer"):
        opener.viewer_argv(tmp_path / "a.exe")


def test_viewer_unit_is_cut_off(airlock_env: Path, tmp_path: Path) -> None:
    user = pwd.getpwuid(os.getuid())
    scratch = tmp_path / "F-000012-abc"
    (scratch / "home").mkdir(parents=True)
    prog = opener.private_bus(["eog", "--new-instance", str(scratch / "x.png")], scratch)
    argv = opener.unit_argv(prog, scratch, user, {"WAYLAND_DISPLAY": "wayland-0"})
    props = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
    for want in (
        "PrivateNetwork=yes",
        "PrivateDevices=yes",
        "ProtectSystem=strict",
        "ProtectHome=tmpfs",
        "PrivateTmp=yes",
        "NoNewPrivileges=yes",
        f"ReadWritePaths={scratch}",
        f"InaccessiblePaths=-{airlock_env / 'output'}",
        f"InaccessiblePaths=-{airlock_env / 'assets'}",
        f"InaccessiblePaths=-{airlock_env / 'state'}",
    ):
        assert want in props, want
    envs = dict(argv[i + 1].split("=", 1) for i, a in enumerate(argv) if a == "-E")
    assert envs["HOME"] == str(scratch / "home")
    assert envs["DBUS_SESSION_BUS_ADDRESS"] == opener.NO_BUS  # never the desktop's bus
    tail = argv[argv.index("--") + 1 :]
    assert tail[0] == "/usr/bin/dbus-run-session" and tail[-3:] == prog[-3:]
    conf = Path(tail[1].split("=", 1)[1])
    text = conf.read_text(encoding="utf-8")
    assert "<servicedir" not in text and "<standard_session_servicedirs" not in text


def test_scratch_folders_are_private_and_only_ours_are_removed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(opener.SCRATCH_ROOT_ENV, str(tmp_path / "open"))
    folder = opener.make_scratch(pwd.getpwuid(os.getuid()), "F-000012")
    assert folder.parent == tmp_path / "open" and folder.name.startswith("F-000012-")
    assert (folder.stat().st_mode & 0o777) == 0o700
    other = tmp_path / "keep"
    other.mkdir()
    opener.drop_scratch(other)
    assert other.exists(), "a folder outside the scratch root is never removed"
    opener.drop_scratch(folder)
    assert not folder.exists()


@pytest.mark.parametrize("bad", ["F-12", "x", "F-000012; rm -rf /", ""])
def test_only_finding_ids_are_looked_up(tmp_path: Path, bad: str) -> None:
    with pytest.raises(opener.OpenRefused, match="not a finding ID"):
        opener.locate(tmp_path, bad)


def test_triage_hash_is_used_only_when_unambiguous(tmp_path: Path) -> None:
    tri = tmp_path / "modules" / "malware" / "triage"
    tri.mkdir(parents=True)
    head = "﻿path,size_bytes,md5,sha1,sha256,verdict\r\n"
    (tri / "batch-0001.csv").write_text(
        head + f"/a.txt,10,{'1' * 32},x,{'2' * 64},no_match\r\n"
        f"/b.txt,5,{'3' * 32},x,{'4' * 64},no_match\r\n",
        encoding="utf-8",
    )
    assert opener.triage_hashes(tmp_path, "/a.txt", 10) == ("2" * 64, "1" * 32)
    assert opener.triage_hashes(tmp_path, "/a.txt", 11) == ("", "")
    (tri / "batch-0002.csv").write_text(
        head + f"/b.txt,5,{'5' * 32},x,{'6' * 64},no_match\r\n", encoding="utf-8"
    )
    assert opener.triage_hashes(tmp_path, "/b.txt", 5) == ("", ""), "two files, one path: none"


def test_a_flagged_file_opens_only_when_viewing_it_is_asked_for() -> None:
    """Task 4H.15: --view-flagged (law-enforcement runs, checked by the runner) lets it through;
    unscreened pictures and unhashed files stay refused either way."""
    flagged = _info(filename="x.jpg", path="/x.jpg", sensitive_flag=1)
    with pytest.raises(opener.OpenRefused, match="--view-flagged"):
        opener.check_openable(flagged)
    opener.check_openable(flagged, allow_flagged=True)
    with pytest.raises(opener.OpenRefused, match="did not clear"):
        opener.check_openable(_info(filename="x.png", path="/x.png"), allow_flagged=True)
    with pytest.raises(opener.OpenRefused, match="did not hash"):
        opener.check_openable(_info(sensitive_flag=1, sha256="", md5=""), allow_flagged=True)
    assert "child sexual abuse material" in opener.FLAGGED_WARNING
    assert "recorded" in opener.FLAGGED_WARNING
