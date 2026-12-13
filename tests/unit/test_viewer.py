"""forensic-view (task 4H.2): only a run's report.html and case.sqlite are opened, only as
files, and the viewer is started with no network and the run folder read-only."""

from __future__ import annotations

import json
import os
import pwd
from collections.abc import Sequence
from pathlib import Path

import pytest

from airlock_common import proc
from forensic_analyze import viewer


def _run_folder(root: Path, case: str = "case-1", run: str = "20261125T000000Z") -> Path:
    folder = root / "output" / "cases" / case / run
    folder.mkdir(parents=True)
    (folder / "run.json").write_text("{}", encoding="utf-8")
    (folder / "report.html").write_text("<p>report</p>", encoding="utf-8")
    (folder / "case.sqlite").write_bytes(b"SQLite format 3\x00")
    return folder


class Recorder:
    def __init__(self, stdout: str = "", returncode: int = 0) -> None:
        self.calls: list[list[str]] = []
        self.stdout, self.returncode = stdout, returncode

    def __call__(self, argv: Sequence[str]) -> proc.Result:
        self.calls.append([str(a) for a in argv])
        return proc.Result(list(self.calls[-1]), self.returncode, self.stdout, "")


@pytest.fixture
def desktop(airlock_env: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An analyst's desktop session: a non-root sudo caller with a display socket."""
    me = pwd.getpwuid(os.getuid())
    uid = me.pw_uid or pwd.getpwnam("nobody").pw_uid
    runtime = airlock_env / "runtime"
    runtime.mkdir()
    monkeypatch.setenv("AIRLOCK_ALLOW_NONROOT", "1")
    monkeypatch.setenv("SUDO_UID", str(uid))
    monkeypatch.setenv("AIRLOCK_VIEW_RUNTIME_DIR", str(runtime))
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setattr(viewer.shutil, "which", lambda name: f"/usr/bin/{name}")
    return airlock_env


@pytest.mark.parametrize(
    "address",
    [
        "http://127.0.0.1/",
        "https://example.invalid/report.html",
        "file:///tmp/report.html",
        "about:blank",
        "javascript:alert(1)",
        "ftp://host/case.sqlite",
        "data:text/html,x",
        "//host/report.html://",
    ],
)
def test_addresses_are_refused(desktop: Path, address: str, capsys: pytest.CaptureFixture) -> None:
    run = Recorder()
    assert viewer.main([address], run=run) == 1
    assert run.calls == []
    assert "never an address" in capsys.readouterr().err


def test_only_the_two_run_files_open(desktop: Path, capsys: pytest.CaptureFixture) -> None:
    folder = _run_folder(desktop)
    other = folder / "findings.csv"
    other.write_text("a\n", encoding="utf-8")
    run = Recorder()
    assert viewer.main([str(other)], run=run) == 1
    assert viewer.main(["/etc/passwd"], run=run) == 1
    link = folder.parent / "report.html"
    link.symlink_to("/etc/passwd")
    assert viewer.main([str(link)], run=run) == 1
    (folder / "report.html").unlink()
    assert viewer.main([str(folder)], run=run) == 1
    assert run.calls == []
    assert "evidence-report" in capsys.readouterr().err


def test_report_opens_with_no_network_and_a_read_only_run_folder(desktop: Path) -> None:
    folder = _run_folder(desktop)
    run = Recorder()
    assert viewer.main([str(folder)], run=run) == 0
    (argv,) = run.calls
    assert argv[0] == "systemd-run"
    unit, command = argv[: argv.index("--")], argv[argv.index("--") + 1 :]
    props = [unit[i + 1] for i, a in enumerate(unit) if a == "-p"]
    assert "PrivateNetwork=yes" in props
    assert f"ReadOnlyPaths={folder.resolve()}" in props
    uid = int(os.environ["SUDO_UID"])
    assert f"--uid={uid}" in unit
    assert uid != 0
    assert command == ["epiphany", "--private-instance", (folder / "report.html").as_uri()]
    env = [unit[i + 1] for i, a in enumerate(unit) if a == "-E"]
    assert "DISPLAY=:0" in env
    assert any(e.startswith("XDG_RUNTIME_DIR=") for e in env)
    assert "WEBKIT_DISABLE_DMABUF_RENDERER=1" in env  # task 4J.14: idle-page crashes


def test_database_opens_read_only(desktop: Path) -> None:
    folder = _run_folder(desktop)
    run = Recorder()
    assert viewer.main(["--database", str(folder)], run=run) == 0
    assert viewer.main([str(folder / "case.sqlite")], run=run) == 0
    for argv in run.calls:
        command = argv[argv.index("--") + 1 :]
        assert command == ["sqlitebrowser", "--read-only", str(folder / "case.sqlite")]
        assert "PrivateNetwork=yes" in argv


def test_newest_run_is_the_default(desktop: Path) -> None:
    old = _run_folder(desktop, run="20261124T000000Z")
    new = _run_folder(desktop, case="case-2")
    os.utime(old / "run.json", (1_000_000, 1_000_000))
    assert viewer.latest_run() == new
    run = Recorder()
    assert viewer.main([], run=run) == 0
    assert run.calls[0][-1] == (new / "report.html").as_uri()


def test_no_run_and_no_desktop_are_refused(
    desktop: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    run = Recorder()
    assert viewer.main([], run=run) == 1
    assert "no finished run" in capsys.readouterr().err
    folder = _run_folder(desktop)
    monkeypatch.delenv("DISPLAY")
    assert viewer.main([str(folder)], run=run) == 1
    assert "no desktop session" in capsys.readouterr().err
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setenv("SUDO_UID", "0")
    assert viewer.main([str(folder)], run=run) == 1
    assert "never runs as root" in capsys.readouterr().err
    assert run.calls == []


def test_missing_viewer_is_refused(
    desktop: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture
) -> None:
    folder = _run_folder(desktop)
    monkeypatch.setattr(
        viewer.shutil, "which", lambda name: None if name == "epiphany" else f"/usr/bin/{name}"
    )
    run = Recorder()
    assert viewer.main([str(folder)], run=run) == 1
    assert "epiphany is not installed" in capsys.readouterr().err
    assert run.calls == []


def test_refusals_and_openings_are_logged(desktop: Path) -> None:
    folder = _run_folder(desktop)
    assert viewer.main(["http://127.0.0.1/"], run=Recorder()) == 1
    assert viewer.main([str(folder)], run=Recorder()) == 0
    events = [
        json.loads(line)["event"]
        for path in sorted(p for p in (desktop / "session").rglob("*") if p.is_file())
        if not path.is_symlink()
        for line in path.read_text(encoding="utf-8").splitlines()
    ]
    assert [e for e in events if not e.startswith("session_")] == ["refused", "viewer_opened"]


def _probe(devices: list[str], namespace: str = "net:[1]") -> str:
    return json.dumps({"ns": namespace, "devices": devices}) + "\n"


def test_self_test_passes_only_when_cut_off(desktop: Path, capsys: pytest.CaptureFixture) -> None:
    run = Recorder(stdout=_probe(["lo"]))
    assert viewer.main(["--self-test"], run=run) == 0
    assert "PrivateNetwork=yes" in run.calls[0]
    assert "no network device but loopback" in capsys.readouterr().out
    own = os.readlink("/proc/self/ns/net")
    for bad in (
        Recorder(stdout=_probe(["eth0", "lo"])),
        Recorder(stdout=_probe(["lo"], own)),
        Recorder(stdout=_probe([])),
        Recorder(stdout=""),
        Recorder(stdout=_probe(["lo"]), returncode=1),
    ):
        assert viewer.main(["--self-test"], run=bad) == 1
    assert "refused" in capsys.readouterr().err


def test_self_test_uses_the_same_isolation_as_the_viewer(desktop: Path) -> None:
    """The check must test the setting the viewer runs with, or it proves nothing."""
    folder = _run_folder(desktop)
    opened, probe = Recorder(), Recorder(stdout=_probe(["lo"]))
    viewer.main([str(folder)], run=opened)
    viewer.main(["--self-test"], run=probe)
    for prop in viewer._ISOLATION:
        assert prop in opened.calls[0]
        assert prop in probe.calls[0]
