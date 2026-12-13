"""The "ask the database" window (4H.13): how it is started, when it opens by itself, and that
the GTK 4 widgets it uses exist in the system Python's bindings (which the image installs).

Nothing here opens a window: the window is drawn on a headless GNOME Shell by
tests/functional/test_review_windows.sh.
"""

from __future__ import annotations

import dataclasses
import os
import pwd
import re
import subprocess
from pathlib import Path

import pytest
from test_findings_support import build_run

from airlock_ai import askdb_window as aw
from airlock_ai import escalate
from airlock_common import proc
from forensic_analyze import cli, export_sqlite, opener, viewer

REPO = Path(__file__).resolve().parents[2]
PYLIB = REPO / "ansible" / "roles" / "session_tools" / "files" / "pylib"
WINDOW = PYLIB / "airlock_ai" / "askdb_window.py"
SYSTEM_PY = Path("/usr/bin/python3")


@pytest.fixture
def run_dir(airlock_env: Path) -> Path:
    run = airlock_env / "output" / "cases" / "C-1" / "R-1"
    run.mkdir(parents=True)
    build_run(run)
    export_sqlite.build(run)
    return run


_INFO = opener.FileInfo(
    finding_id="F-000007", evidence_id="E", path="/x", filename="x", volume_index=0,
    inode="64", inode_ref="v0:64-1", sha256="a" * 64, md5="", size_bytes=1,
    sensitive_flag=None, carved_path="",
)  # fmt: skip


def _user() -> pwd.struct_passwd:
    return pwd.getpwuid(os.getuid())


def test_unit_reaches_only_localhost_and_cannot_change_the_run(run_dir: Path) -> None:
    argv = aw.unit_argv(run_dir, _user(), {"WAYLAND_DISPLAY": "wayland-0"}, wait=False)
    props = [argv[i + 1] for i, a in enumerate(argv) if a == "-p"]
    assert props == ["IPAddressDeny=any", "IPAddressAllow=localhost", f"ReadOnlyPaths={run_dir}"]
    assert "--wait" not in argv and f"--uid={os.getuid()}" in argv
    assert argv[argv.index("--") + 1 :] == [aw.COMMAND, "--show", str(run_dir)]
    assert "WAYLAND_DISPLAY=wayland-0" in argv and any(a.startswith("AIRLOCK_PYLIB=") for a in argv)
    assert "--wait" in aw.unit_argv(run_dir, _user(), {}, wait=True)


def test_window_opens_by_itself_only_on_a_desktop_after_a_run(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    said: list[str] = []
    calls: list[list[str]] = []

    def fake_run(argv):
        calls.append(list(argv))
        return proc.Result(list(argv), 0, "", "")

    monkeypatch.setattr(viewer, "desktop_user", _user)
    monkeypatch.setattr(viewer, "session_env", lambda _u, _e: {"WAYLAND_DISPLAY": "wayland-0"})
    monkeypatch.setattr(aw.proc, "run", lambda argv, **_kw: fake_run(argv))
    monkeypatch.delenv(aw.NO_WINDOW_ENV, raising=False)

    aw.offer_after_run(run_dir, interactive=False, say=said.append)
    assert calls == [] and said == [], "a run with no terminal opens no window"
    monkeypatch.setenv(aw.NO_WINDOW_ENV, "1")
    aw.offer_after_run(run_dir, interactive=True, say=said.append)
    assert calls == [], "the tests' opt-out is honoured"
    monkeypatch.delenv(aw.NO_WINDOW_ENV)
    aw.offer_after_run(run_dir.parent, interactive=True, say=said.append)
    assert calls == [], "no case.sqlite, no window"
    aw.offer_after_run(run_dir, interactive=True, say=said.append)
    assert len(calls) == 1 and calls[0][0] == "systemd-run"
    assert said[-1].startswith("Ask the database: a window has opened")

    def no_desktop(_u, _e):
        raise viewer.ViewError("no desktop session found for the viewer window")

    monkeypatch.setattr(viewer, "session_env", no_desktop)
    aw.offer_after_run(run_dir, interactive=True, say=said.append)
    assert "not opened (no desktop session" in said[-1] and f"forensic-askdb {run_dir}" in said[-1]


def test_launch_refuses_a_run_without_its_database(run_dir: Path) -> None:
    with pytest.raises(aw.WindowError, match=r"has no case\.sqlite"):
        aw.launch(run_dir.parent, wait=False)


def _has_gtk4() -> bool:
    if not SYSTEM_PY.exists():
        return False
    probe = "import gi; gi.require_version('Gtk', '4.0'); from gi.repository import Gtk"
    return (
        subprocess.run([str(SYSTEM_PY), "-c", probe], capture_output=True, check=False).returncode
        == 0
    )


@pytest.mark.skipif(not _has_gtk4(), reason="needs the GTK 4 bindings for the system Python")
def test_the_gtk_4_widgets_the_window_uses_exist() -> None:
    """No display here: drawing the window is tests/functional/test_review_windows.sh."""
    names = sorted(
        set(re.findall(r"\bGtk\.([A-Z][A-Za-z]+)\b", WINDOW.read_text(encoding="utf-8")))
    )
    probe = (
        "import gi, sys; gi.require_version('Gtk', '4.0'); from gi.repository import Gtk; "
        "missing = [n for n in sys.argv[1:] if not hasattr(Gtk, n)]; print(missing)"
    )
    res = subprocess.run(
        [str(SYSTEM_PY), "-c", probe, *names], capture_output=True, text=True, check=False
    )
    assert res.returncode == 0 and res.stdout.strip() == "[]", res.stdout + res.stderr
    assert "ColumnView" in names and "ApplicationWindow" in names


def test_open_uses_the_rows_finding_id_and_runs_the_opener_as_root(tmp_path: Path) -> None:
    """4H.14: the button opens the file of the selected row through forensic-analyze --open."""
    assert aw.row_finding_id(["path", "finding_id"], ["/a", "F-000012"]) == "F-000012"
    assert aw.row_finding_id(["finding_ids"], ["F-000003 F-000009"]) == "F-000003"
    assert aw.row_finding_id(["path"], ["/a"]) == ""
    assert aw.row_finding_id(["finding_id"], [None]) == ""
    run_dir = tmp_path / "R-1"
    calls: list[list[str]] = []

    def ok(argv):
        calls.append(list(argv))
        return proc.Result(list(argv), 0, "F-000012: the copy matches the run's sha256\n", "")

    assert aw.open_finding(run_dir, "F-000012", run=ok).startswith("F-000012: the copy matches")
    assert calls == [
        ["sudo", "-n", aw.FORENSIC_ANALYZE, "--open", str(run_dir), "--finding", "F-000012"]
    ]

    def refused(argv):
        return proc.Result(list(argv), 1, "", "forensic-analyze: Nothing was opened: flagged.\n")

    with pytest.raises(aw.WindowError, match="Nothing was opened: flagged"):
        aw.open_finding(run_dir, "F-000012", run=refused)
    with pytest.raises(aw.WindowError, match="not a finding ID"):
        aw.open_finding(run_dir, "F-1; rm -rf /", run=ok)


def test_a_flagged_or_listed_row_offers_escalation_instead_of_opening(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """4H.16: the open button offers forensic-escalate for a file on a case hash list or
    flagged by screening; any other file just opens."""
    plain = dataclasses.replace(_INFO, path="/a.txt")
    monkeypatch.setattr(escalate, "case_hits", lambda _r: [
        {"finding_id": "F-000007", "path": "/x.zip", "sha256": "", "list": "Agency list"}
    ])  # fmt: skip
    monkeypatch.setattr(opener, "locate", lambda _r, fid: {
        "F-000007": dataclasses.replace(_INFO, path="/x.zip"),
        "F-000008": dataclasses.replace(_INFO, path="/x.zip"),
        "F-000009": dataclasses.replace(_INFO, path="/p.jpg", sensitive_flag=1),
        "F-000010": plain,
    }[fid])  # fmt: skip
    assert "case hash list 'Agency list'" in aw.escalation_reason(run_dir, "F-000007")
    assert "on a case hash list" in aw.escalation_reason(run_dir, "F-000008"), "same file"
    assert "flagged by screening" in aw.escalation_reason(run_dir, "F-000009")
    assert aw.escalation_reason(run_dir, "F-000010") == ""
    assert aw.escalate_argv(run_dir, "F-000009") == [
        "sudo", "-n", aw.FORENSIC_ESCALATE, "--run", str(run_dir), "--finding", "F-000009",
        "--yes",
    ]  # fmt: skip
    with pytest.raises(aw.WindowError):
        aw.escalate_argv(run_dir, "F-1 --yes")


def test_a_run_with_case_matches_offers_escalation_before_the_window(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    hit = {"finding_id": "F-000007", "path": "/x.zip", "sha256": "", "list": "L"}
    monkeypatch.setattr(escalate, "case_hits", lambda _r: [hit])
    monkeypatch.setattr(aw, "offer_after_run", lambda *_a, **_kw: calls.append("window"))
    monkeypatch.setattr(escalate, "offer", lambda *_a, **_kw: calls.append("offer") or False)
    cli._offer_review(run_dir)
    assert calls == ["offer", "window"], "declined: the window still opens"
    calls.clear()
    monkeypatch.setattr(escalate, "offer", lambda *_a, **_kw: calls.append("offer") or True)
    cli._offer_review(run_dir)
    assert calls == ["offer"], "escalated: no window"
