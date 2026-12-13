"""Runner and CLI without root: an image-file target, the "none" sandbox, test modules.

Tasks 4C.1, 4C.17, 4C.18, 4C.20, 4C.22, 4C.25, 4C.26, 2B.17, 4G.1. The same flow against a
real read-only loop device runs in tests/functional/test_analyze_quick.sh.
"""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import os
import re
import shutil
import stat
from pathlib import Path
from typing import Any

import pytest

from airlock_common import timeutil
from airlock_hashsets import caselist
from forensic_analyze import carveplan, cli, fsdetect, runner, signing
from forensic_analyze import modules as modules_pkg
from forensic_analyze import sandbox as sb
from forensic_analyze.api import Volume
from forensic_analyze.modules import carve, images, video

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")

MODULES = """
import os
from forensic_analyze.api import Module, ModuleResult

class Rows(Module):
    name = "inventory"
    title = "Rows"
    fs_types = frozenset({"ntfs"})
    order = 10
    def run(self, ctx):
        for i in range(3):
            ctx.emit({
                "category": "inventory", "artifact_type": "file_entry", "message": f"entry {i}",
                "derivation": "observed", "source_tool": "test", "tool_version": "1",
                "parser": "test", "path": f"/f{i}.txt",
            })
        (ctx.workdir / "export").mkdir(exist_ok=True)
        (ctx.workdir / "export" / "copy.bin").write_bytes(b"copy")
        from forensic_analyze import inventory_index
        inventory_index.write_index(inventory_index.index_path(ctx.run_dir), [
            {"volume_index": 0, "inode": "64-128-2", "path": "/f0.txt", "size_bytes": 1,
             "allocated": True, "deleted": False, "mtime": None, "atime": None,
             "ctime": None, "crtime": None}])
        ctx.log("model_used", model_id="none", model_sha256="0" * 64)
        return ModuleResult("ok", counts={"entries": 3})

class Boom(Module):
    name = "recycle_bin"
    title = "Boom"
    order = 20
    def run(self, ctx):
        if os.environ.get("TEST_BOOM") == "interrupt":
            raise KeyboardInterrupt
        if os.environ.get("TEST_BOOM") == "full":
            raise OSError(28, "No space left on device")
        if os.environ.get("TEST_BOOM") == "escalate":
            assert (ctx.run_dir / "forensic-analyze.pid").read_text().strip() == str(os.getpid())
            (ctx.run_dir / "ESCALATED").write_text("{}")
            return ModuleResult("ok")
        if os.environ.get("TEST_BOOM") == "skip":  # task 4I.16
            ctx.emit({
                "category": "recycle_bin", "artifact_type": "recycle_bin_none",
                "message": "found before the skip", "derivation": "observed",
                "source_tool": "test", "tool_version": "1", "parser": "test",
            })
            from forensic_analyze import media, skipstep
            skipstep.request(ctx.run_dir)
            media.check_escalated(ctx)
            return ModuleResult("ok")
        if os.environ.get("TEST_BOOM") == "files":  # task 4K.4: reads the file list
            from forensic_analyze import inventory_index
            n = len(list(inventory_index.iter_files(ctx.run_dir)))
            ctx.emit({
                "category": "recycle_bin", "artifact_type": "recycle_bin_none",
                "message": f"files listed: {n}", "derivation": "observed",
                "source_tool": "test", "tool_version": "1", "parser": "test",
            })
            return ModuleResult("ok")
        if os.environ.get("TEST_BOOM"):
            raise RuntimeError("parser crashed")
        return ModuleResult("ok")

class Later(Module):
    name = "deletion_history"
    title = "Later"
    order = 30
    def run(self, ctx):
        counter = ctx.run_dir.parent / "later.count"
        counter.write_text(str(int(counter.read_text()) + 1 if counter.exists() else 1))
        return ModuleResult("ok")
"""


@pytest.fixture
def env(airlock_env: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    mods = airlock_env / "mods"
    mods.mkdir()
    files = []
    for cls in ("Rows", "Boom", "Later"):
        f = mods / f"m_{cls.lower()}.py"
        f.write_text(MODULES + f"\nMODULE = {cls}()\n")
        files.append(str(f))
    monkeypatch.setenv("AIRLOCK_EXTRA_MODULES", ":".join(files))
    # Only the test modules: hide the real modules so these tests do not need TSK.
    monkeypatch.setattr(modules_pkg, "__path__", [])
    monkeypatch.delenv("TEST_BOOM", raising=False)
    img = airlock_env / "evidence.img"
    img.write_bytes(b"\x11" * 65536)
    fs = {"type": "ntfs"}

    def fake_open(source: str, *, raw: bool, sandbox: Any = None) -> sb.EvidenceHandle:
        return sb.EvidenceHandle(source, source, "path", "test")

    def fake_detect(path: Any, **kw: Any) -> list[Volume]:
        return [Volume(0, 0, 65536, fs["type"], "EVID")]

    monkeypatch.setattr(sb, "open_evidence", fake_open)
    monkeypatch.setattr(fsdetect, "detect", fake_detect)
    monkeypatch.setattr(runner.shutil, "which", lambda name: None)  # no evidence-report
    return {"root": airlock_env, "img": img, "fs": fs, "out": airlock_env / "output"}


def _args(env: dict[str, Any], *extra: str) -> list[str]:
    return [
        "--authority-ack",
        "--target",
        str(env["img"]),
        "--output",
        str(env["out"]),
        "--examiner",
        "Unit Examiner",
        "--case-id",
        "U-1",
        "--preset",
        "quick",
        "--sandbox",
        "none",
        "--yes",
        *extra,
    ]


def _runs(env: dict[str, Any], case_id: str = "U-1") -> list[Path]:
    return sorted((env["out"] / "cases" / case_id).glob("R-*"))


@needs_openssl
def test_full_run_via_cli(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    case_list = env["img"].parent / "agency-list.txt"
    case_list.write_text("a" * 64 + "\n", encoding="ascii")
    imported = caselist.import_list(case_list, "Agency list")
    rc = cli.main(
        _args(
            env,
            "--reference-time",
            "2026-11-15T00:00:00Z",
            "--write-blocker",
            "yes",
            "--blocker-make",
            "Make",
            "--blocker-report-url",
            "https://example.org/r",
        )
    )
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "Read-directly mode" in out
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    assert doc["status"] == "complete"
    assert doc["config"]["preset"] == "quick" and doc["config"]["target"] == str(env["img"])
    assert doc["hashes"]["before"]["sha256"] == doc["hashes"]["after"]["sha256"]
    assert doc["case_hashsets"] == [imported.to_dict()]  # 4H.1: which lists the run used
    assert (
        doc["case_hashsets"][0]["source_sha256"]
        == hashlib.sha256(case_list.read_bytes()).hexdigest()
    )
    assert doc["write_requests"]["analysis_copy"]["method"] == "not_applicable"
    assert doc["write_requests_total"] is None  # an image file is checked by hash instead
    assert doc["write_blocker"]["in_use"] == "yes" and doc["write_blocker"]["make"] == "Make"
    assert doc["authority_ack"]["acknowledged"] is True
    assert doc["clock"]["clock_offset_seconds"] is not None
    assert [m["name"] for m in doc["modules"]][:3] == [
        "inventory",
        "recycle_bin",
        "deletion_history",
    ]
    assert doc["modules"][3]["status"] == "not_available"  # malware not on this build
    assert doc["summary"]["modules"][0]["status"] == "not_available"  # skipped/failed first
    assert doc["summary"]["findings_total"] == 3
    assert doc["models"] and doc["models"][0]["model_id"] == "none"
    rows = [json.loads(x) for x in (rd / "findings.jsonl").read_text().splitlines()]
    assert [r["finding_id"] for r in rows] == ["F-000001", "F-000002", "F-000003"]
    assert all(r["evidence_sha256"] == doc["hashes"]["before"]["sha256"] for r in rows)
    assert (rd / "modules" / "inventory" / ".done").exists()
    assert signing.verify(rd) == []
    assert doc["signing"]["public_key_sha256"]
    assert not list((env["out"] / "cases" / "U-1").glob(".*.lock"))


@needs_openssl
def test_module_failure_is_shown_and_run_continues(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TEST_BOOM", "1")
    rc = cli.main(_args(env))
    out = capsys.readouterr().out
    assert rc == 0
    assert "Module recycle_bin failed: RuntimeError: parser crashed. The run continues." in out
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    status = {m["name"]: m["status"] for m in doc["modules"]}
    assert status == {
        "inventory": "ok",
        "recycle_bin": "failed",
        "deletion_history": "ok",
        "malware": "not_available",
    }
    assert doc["summary"]["failed"] == ["recycle_bin"]
    assert doc["summary"]["modules"][0]["name"] == "recycle_bin"
    assert not (rd / "modules" / "recycle_bin" / ".done").exists()
    assert any(e["where"] == "recycle_bin" for e in doc["errors"])


@needs_openssl
def test_ntfs_module_skipped_on_exfat(env: dict[str, Any]) -> None:
    env["fs"]["type"] = "exfat"
    assert cli.main(_args(env)) == 0
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    inv = next(m for m in doc["modules"] if m["name"] == "inventory")
    assert inv["status"] == "skipped" and "needs a ntfs volume; found: exfat" in inv["reason"]


@needs_openssl
def test_interrupted_run_resumes_without_rerunning_done_modules(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TEST_BOOM", "interrupt")
    assert cli.main(_args(env)) == 130
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    # Task 4J.3: the stop is recorded with what was running, and the run can be resumed.
    assert doc["status"] == "stopped"
    (stop,) = doc["stops"]
    assert stop["by"] == "operator (Ctrl+C twice)" and stop["during"].startswith("the step ")
    assert '"event":"run_stopped_by_operator"' in (rd / "logs" / "run.jsonl").read_text()
    assert (rd / "modules" / "inventory" / ".done").exists()
    monkeypatch.delenv("TEST_BOOM")
    assert cli.main(["--resume", str(rd), "--sandbox", "none"]) == 0
    doc = json.loads((rd / "run.json").read_text())
    assert doc["status"] == "complete" and len(doc["resumes"]) == 1
    log = (rd / "logs" / "run.jsonl").read_text()
    assert '"event":"module_skipped_done","module":"inventory"' in log
    assert (rd.parent / "later.count").read_text() == "1"
    assert signing.verify(rd) == []
    assert cli.main(["--resume", str(rd)]) == 1  # already complete


def test_escalate_marker_stops_the_run_and_blocks_resume(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("TEST_BOOM", "escalate")
    assert cli.main(_args(env)) == 1
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    assert doc["status"] == "escalated"
    assert not (rd / "findings.jsonl").exists()  # no merge, export or signing after the marker
    assert not (rd / "outputs.sha256").exists()
    assert not (rd / "modules" / "deletion_history" / ".done").exists()  # next module never ran
    assert not (rd / "forensic-analyze.pid").exists()
    monkeypatch.delenv("TEST_BOOM")
    assert cli.main(["--resume", str(rd), "--sandbox", "none"]) == 1


@needs_openssl
def test_output_full_stops_with_resume_hint(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TEST_BOOM", "full")
    assert cli.main(_args(env)) == 1
    out = capsys.readouterr().out
    assert "output drive is full" in out and "--resume" in out
    (rd,) = _runs(env)
    assert json.loads((rd / "run.json").read_text())["status"] == "incomplete"
    assert errno.ENOSPC == 28


@needs_openssl
def test_config_replay_and_purge(env: dict[str, Any]) -> None:
    assert cli.main(_args(env, "--purge-exports")) == 0
    (rd,) = _runs(env)
    assert not (rd / "modules" / "inventory" / "export").exists()
    doc = json.loads((rd / "run.json").read_text())
    assert doc["purge"]["removed_files"] == 1
    assert signing.verify(rd) == []
    rc = cli.main(["--config", str(rd / "run.json"), "--authority-ack", "--yes"])
    assert rc == 0
    rd1, rd2 = sorted(_runs(env), key=lambda p: p.stat().st_mtime)
    d1 = json.loads((rd1 / "run.json").read_text())
    d2 = json.loads((rd2 / "run.json").read_text())
    assert d1["config"] == d2["config"]
    assert d1["plan"]["planned"] == d2["plan"]["planned"]


@needs_openssl
def test_report_command_is_called(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    bindir = env["root"] / "bin"
    bindir.mkdir()
    rep = bindir / "evidence-report"
    rep.write_text('#!/bin/sh\necho "<html>report</html>" > "$1/report.html"\n')
    rep.chmod(rep.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(
        runner.shutil, "which", lambda name: str(rep) if name == "evidence-report" else None
    )
    assert cli.main(_args(env)) == 0
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    assert doc["report"]["status"] == "ok"
    assert "report.html" in (rd / "outputs.sha256").read_text()


def test_cli_needs_flags_when_not_interactive(
    env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    assert cli.main(["--target", str(env["img"]), "--yes"]) == 2
    assert "--authority-ack" in capsys.readouterr().out
    assert cli.main(["--authority-ack", "--yes", "--examiner", "x"]) == 2
    assert "--target" in capsys.readouterr().out
    args = [a for a in _args(env) if a != "--yes"]
    assert cli.main(args) == 2
    assert "pass --yes with --target" in capsys.readouterr().out
    assert cli.main([*_args(env), "--reference-time", "2026-11-15 10:00"]) == 2
    assert cli.main([*_args(env), "--preset", "custom"]) == 2


@needs_openssl
def test_carve_level_is_recorded_and_refused_without_room(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4H.4: a run carves only when --carve-level says so, and the level is in run.json."""
    space = {"bytes": 4096}
    monkeypatch.setattr(
        carveplan,
        "measure",
        lambda *_a, **_k: [carveplan.VolumeSpace(0, "ntfs", space["bytes"], "bitmap")],
    )
    assert cli.main(_args(env)) == 0
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    assert doc["config"]["carve"] == "no" and doc["plan"]["carve"] == "no"
    assert "carve" not in doc["plan"]["planned"] + doc["plan"]["not_available"]

    assert cli.main(_args(env, "--carve-level", "all")) == 0
    rd2 = max(_runs(env), key=lambda p: p.stat().st_mtime_ns)
    doc = json.loads((rd2 / "run.json").read_text())
    assert doc["config"]["carve"] == "all" and doc["plan"]["carve"] == "all"
    # These tests hide the real modules, so the carve module is planned and reported missing.
    assert doc["plan"]["not_available"][-1] == "carve"

    # More unused space than the output drive holds: refused before a run folder is made.
    space["bytes"] = 1 << 60
    before = _runs(env)
    capsys.readouterr()
    assert cli.main(_args(env, "--carve-level", "all")) != 0
    out = capsys.readouterr()
    assert "refused" in out.out + out.err and "NOT ENOUGH ROOM" in out.out + out.err
    assert _runs(env) == before


def test_dry_run_writes_nothing(env: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main([*_args(env), "--dry-run"]) == 0
    plan = json.loads(capsys.readouterr().out.split("\n", 1)[1])
    assert [m["name"] for m in plan["modules"]] == ["inventory", "recycle_bin", "deletion_history"]
    assert plan["not_available"] == ["malware"]
    assert not (env["out"] / "cases").exists()


def test_every_prompt_has_a_flag() -> None:
    parser = cli.build_parser()
    flags = {o for a in parser._actions for o in a.option_strings}
    for needed in (
        "--target",
        "--mode",
        "--output",
        "--preset",
        "--modules",
        "--case-id",
        "--exhibit-id",
        "--examiner",
        "--authority-ref",
        "--notes",
        "--authority-ack",
        "--write-blocker",
        "--blocker-make",
        "--blocker-model",
        "--blocker-firmware",
        "--blocker-report-url",
        "--reference-time",
        "--reference-source",
        "--bitlocker-key-file",
        "--purge-exports",
        "--yes",
        "--config",
        "--resume",
        "--dry-run",
        "--imager",
        "--images-dir",
    ):
        assert needed in flags, needed


def test_wrapper_script_is_the_contract_pattern() -> None:
    wrapper = Path(cli.__file__).parents[2] / "bin" / "forensic-analyze"
    text = wrapper.read_text()
    assert text.startswith("#!/usr/bin/python3\n")
    assert 'os.environ.get("AIRLOCK_PYLIB", "/opt/airlock/lib/python")' in text
    assert "from forensic_analyze.cli import main" in text
    assert os.access(wrapper, os.X_OK)


@needs_openssl
def test_bitlocker_unlock_feeds_the_modules(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def detect(path: Any, **kw: Any) -> list[Volume]:
        if str(path).endswith("decrypted.raw"):
            return [Volume(0, 0, 65536, "ntfs", "DECRYPTED")]
        return [Volume(0, 0, 65536, "bitlocker", "", bitlocker=True)]

    def unlock(path: str, key: Path | None, out_dir: Path, *, tool: Any) -> Any:
        assert key is not None and key.read_text().startswith("111111")
        out_dir.mkdir(parents=True, exist_ok=True)
        img = out_dir / "decrypted.raw"
        img.write_bytes(b"plain")
        img.chmod(0o444)
        return fsdetect.UnlockResult(img, ["fve-dd", "-r", "<redacted>", "-o", str(img), path])

    monkeypatch.setattr(fsdetect, "detect", detect)
    monkeypatch.setattr(fsdetect, "unlock", unlock)
    key = env["root"] / "key.txt"
    key.write_text("111111-222222-333333-444444-555555-666666-777777-888888\n")
    assert cli.main(_args(env, "--bitlocker-key-file", str(key))) == 0
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    assert doc["bitlocker"]["unlocked"] is True
    assert doc["volumes"][0]["label"] == "DECRYPTED"
    assert any("decrypted working copy" in d for d in doc["deviations"])
    assert "111111" not in (rd / "run.json").read_text()
    inv = next(m for m in doc["modules"] if m["name"] == "inventory")
    assert inv["status"] == "ok"


def test_bitlocker_without_key_stops(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        fsdetect, "detect", lambda path, **kw: [Volume(0, 0, 1, "bitlocker", "", bitlocker=True)]
    )
    assert cli.main(_args(env)) == 1
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    assert doc["status"] == "stopped" and doc["bitlocker"]["found"] is True


# -- answers reused from session start and the last run (review request, 2026-11-24) ----------


def _session_start(offset: float | None = 30.0) -> None:
    from airlock_common import sessionlog  # noqa: PLC0415

    tool = "forensic-session-start"
    sessionlog.new_session(tool)
    sessionlog.log_event(tool, "authority_ack", acknowledged=True, via="prompt")
    if offset is not None:
        sessionlog.log_event(
            tool,
            "clock_check",
            status="reference_entered",
            offset_seconds=offset,
            reference_source="phone",
        )
    sessionlog.log_event(tool, "write_blocker", answer="no", model="", via="prompt")


@needs_openssl
def test_session_start_answers_are_not_asked_again(env: dict[str, Any]) -> None:
    _session_start(offset=30.0)
    args = [a for a in _args(env) if a != "--authority-ack"]
    assert cli.main(args) == 0
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    assert doc["authority_ack"]["via"] == "session"
    # Session offsets are reference minus system; run.json keeps system minus reference.
    assert abs(doc["clock"]["clock_offset_seconds"] + 30.0) < 2
    assert doc["clock"]["reference_source"].startswith("session start ")
    assert (doc["write_blocker"]["in_use"], doc["write_blocker"]["answered_via"]) == (
        "no",
        "session",
    )


def test_a_session_from_before_this_boot_is_not_reused(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import datetime as dt  # noqa: PLC0415

    from forensic_analyze import carryover  # noqa: PLC0415

    _session_start()
    later = dt.datetime.now(dt.UTC) + dt.timedelta(hours=1)
    monkeypatch.setattr(carryover, "boot_time", lambda: later)
    assert carryover.session_answers() == {}
    args = [a for a in _args(env) if a != "--authority-ack"]
    assert cli.main(args) == 2
    assert "--authority-ack" in capsys.readouterr().out


def test_an_unknown_blocker_answer_is_asked_again(airlock_env: Path) -> None:
    from airlock_common import sessionlog  # noqa: PLC0415
    from forensic_analyze import carryover  # noqa: PLC0415

    sessionlog.new_session("forensic-session-start")
    sessionlog.log_event("forensic-session-start", "write_blocker", answer="unknown")
    assert "blocker" not in carryover.session_answers()


def _fake_run(out: Path, case: str, run_id: str, status: str) -> Path:
    rd = out / "cases" / case / run_id
    rd.mkdir(parents=True)
    doc = {
        "status": status,
        "config": {"target": "/dev/nvme0n1"},
        "case": {"case_id": case, "examiner": "E. Xaminer", "agency": "A", "authority_ref": "W-1"},
        "plan": {"planned": ["inventory", "recycle_bin"]},
        "modules": [{"name": "inventory", "status": "ok"}],
    }
    (rd / "run.json").write_text(json.dumps(doc), encoding="utf-8")
    return rd


def test_an_unfinished_run_is_offered_first(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from airlock_common import ui  # noqa: PLC0415

    rd = _fake_run(env["out"], "C-7", "R-1", "stopped")
    _fake_run(env["out"], "C-7", "R-0", "complete")
    asked: list[str] = []
    monkeypatch.setattr(ui, "interactive", lambda: True)
    monkeypatch.setattr(ui, "ask_yes_no", lambda _t, text, **_k: asked.append(text) or True)
    resumed: list[str] = []
    monkeypatch.setattr(cli, "_resume", lambda a: resumed.append(a.resume) or 0)
    assert cli.main(["--output", str(env["out"])]) == 0
    assert resumed == [str(rd)]
    assert "R-1 of case C-7 on /dev/nvme0n1: stopped, 1 of 2 steps done" in asked[0]


def test_same_case_details_as_last_time(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from airlock_common import ui  # noqa: PLC0415
    from forensic_analyze import carryover  # noqa: PLC0415

    _fake_run(env["out"], "C-7", "R-1", "complete")
    last = carryover.last_case(env["out"])
    monkeypatch.setattr(ui, "interactive", lambda: True)
    monkeypatch.setattr(ui, "ask_yes_no", lambda *_a, **_k: True)
    texts: list[str] = []
    monkeypatch.setattr(
        ui, "ask_text", lambda _t, prompt, *_a, **_k: texts.append(prompt) or "EX-2"
    )
    fields = cli.case_fields(cli.build_parser().parse_args([]), {}, last)
    assert texts == ["Exhibit ID for this drive:"]
    assert fields["case_id"] == "C-7" and fields["exhibit_id"] == "EX-2"
    assert (fields["examiner"], fields["agency"], fields["authority_ref"]) == (
        "E. Xaminer",
        "A",
        "W-1",
    )


# ----- carving as a follow-up to a finished run (task 4H.7) -----

CARVE_STUBS = """
from forensic_analyze.api import Module, ModuleResult

def _row(ctx, n):
    ctx.emit({
        "category": "carve", "artifact_type": "carved_file", "message": f"find {n}",
        "derivation": "observed", "source_tool": "test", "tool_version": "1",
        "parser": "test", "path": f"/carved/{n}.png",
    })

class First(Module):
    name = "carve"
    title = "Carve"
    order = 110
    def run(self, ctx):
        _row(ctx, "a")
        _row(ctx, "b")
        return ModuleResult("ok", counts={"found": 2}, details={"level": ctx.options["carve"]})

class More(Module):
    name = "carve"
    title = "Keep"
    order = 110
    appends = True
    def run(self, ctx):
        for n in ctx.options["carve_ids"]:
            _row(ctx, n)
        if "bad" in ctx.options["carve_ids"]:
            return ModuleResult("failed", "not in the carve index of this run: bad")
        return ModuleResult("ok", counts={"chosen_kept": len(ctx.options["carve_ids"])})
"""


@pytest.fixture
def carved(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A finished, signed run that was not carved, and stand-ins for the two carve modules."""
    scope: dict[str, Any] = {}
    exec(CARVE_STUBS, scope)  # noqa: S102
    monkeypatch.setattr(carve, "MODULE", scope["First"]())
    monkeypatch.setattr(carve, "MORE", scope["More"]())
    assert cli.main(_args(env)) == 0
    (env["rd"],) = _runs(env)
    return env


def _carve(env: dict[str, Any], *extra: str) -> int:
    return cli.main(["--carve", str(env["rd"]), "--sandbox", "none", "--yes", *extra])


def _rows(rd: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in (rd / "findings.jsonl").read_text().splitlines()]


def _tree(rd: Path) -> dict[str, bytes]:
    return {str(p.relative_to(rd)): p.read_bytes() for p in sorted(rd.rglob("*")) if p.is_file()}


@needs_openssl
def test_carve_follow_up_adds_rows_and_signs_again(carved: dict[str, Any]) -> None:
    rd = carved["rd"]
    before = _rows(rd)
    doc = json.loads((rd / "run.json").read_text())
    assert doc["target"]["sample"]["sha256"] and "followups" not in doc
    config = doc["config"]

    assert _carve(carved, "--carve-level", "index") == 0
    doc = json.loads((rd / "run.json").read_text())
    (first,) = doc["followups"]
    assert first["status"] == "ok" and first["level"] == "index" and first["number"] == 1
    assert first["target_check"]["method"] == "serial_size_sample"
    assert first["carve_before"] == "none"
    assert doc["status"] == "complete" and doc["config"] == config
    assert next(m for m in doc["modules"] if m["name"] == "carve")["findings"] == 2
    rows = _rows(rd)
    # The earlier rows are there unchanged, ids included; the carve rows come after them.
    assert rows[: len(before)] == before and len(rows) == len(before) + 2
    assert (rd / "outputs.sha256.prev-1").exists()
    assert signing.verify(rd) == []

    # The run now has a carve index: entries are named, and their rows join the two above.
    assert _carve(carved, "--carve-id", "c,d", "--carve-id", "e") == 0
    doc = json.loads((rd / "run.json").read_text())
    assert [f["status"] for f in doc["followups"]] == ["ok", "ok"]
    assert doc["followups"][1]["ids"] == ["c", "d", "e"]
    assert doc["followups"][1]["carve_before"] == "index"
    later = _rows(rd)
    assert later[: len(rows)] == rows and len(later) == len(rows) + 3
    assert next(m for m in doc["modules"] if m["name"] == "carve")["findings"] == 5
    assert (rd / "outputs.sha256.prev-2").exists()
    assert signing.verify(rd) == []


@needs_openssl
def test_carve_follow_up_that_fails_keeps_the_earlier_rows(carved: dict[str, Any]) -> None:
    rd = carved["rd"]
    assert _carve(carved, "--carve-level", "index") == 0
    rows = _rows(rd)
    part = (rd / "modules" / "carve" / "findings.part.jsonl").read_bytes()
    assert _carve(carved, "--carve-id", "bad") == 1
    doc = json.loads((rd / "run.json").read_text())
    assert doc["followups"][1]["status"] == "failed"
    assert "not in the carve index" in doc["followups"][1]["error"]
    assert (rd / "modules" / "carve" / "findings.part.jsonl").read_bytes() == part
    assert _rows(rd) == rows
    # What happened is recorded and signed, not left half done.
    assert signing.verify(rd) == []


@needs_openssl
def test_carve_follow_up_is_refused_on_another_target(
    carved: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    rd, img = carved["rd"], carved["img"]
    before = _tree(rd)
    data = img.read_bytes()
    for changed, why in (
        (b"\x12" + data[1:], "first and last MiB differ"),
        (data + b"\x11" * 512, "size or serial differ"),
    ):
        img.write_bytes(changed)
        capsys.readouterr()
        assert _carve(carved, "--carve-level", "all") != 0
        out = capsys.readouterr()
        assert why in out.out + out.err
        assert _tree(rd) == before
    img.write_bytes(data)

    # A run that does not verify as it stands is not added to, unless forced (logged).
    note = rd / "modules" / "inventory" / "export" / "copy.bin"
    note.write_bytes(b"changed")
    changed_tree = _tree(rd)
    capsys.readouterr()
    assert _carve(carved, "--carve-level", "all") != 0
    out = capsys.readouterr()
    assert "Nothing was carved" in out.out + out.err and _tree(rd) == changed_tree
    assert _carve(carved, "--carve-level", "all", "--force") == 0
    doc = json.loads((rd / "run.json").read_text())
    assert doc["followups"][0]["forced"] is True
    assert signing.verify(rd) == []


@needs_openssl
def test_carve_follow_up_usage(carved: dict[str, Any], capsys: pytest.CaptureFixture[str]) -> None:
    rd = carved["rd"]
    before = _tree(rd)
    # Not carved yet: a level is needed, and index entries cannot be named.
    assert _carve(carved) == 2
    assert _carve(carved, "--carve-id", "x") == 2
    assert _carve(carved, "--carve-level", "chosen") == 2
    assert _carve(carved, "--carve-level", "index", "--carve-pick", "images") == 2
    assert _tree(rd) == before
    assert _carve(carved, "--carve-level", "chosen", "--carve-pick", "images") == 0
    doc = json.loads((rd / "run.json").read_text())
    assert doc["followups"][0]["pick"] == ["images"]
    # With an index: something must be named, and the level cannot be changed.
    assert _carve(carved) == 2
    assert _carve(carved, "--carve-level", "all") == 2
    assert _carve(carved, "--carve-pick", "documents") == 0

    # A run that kept everything has nothing left to add.
    doc = json.loads((rd / "run.json").read_text())
    next(m for m in doc["modules"] if m["name"] == "carve")["details"]["level"] = "all"
    (rd / "run.json").write_text(json.dumps(doc))
    capsys.readouterr()
    assert _carve(carved, "--carve-pick", "documents") != 0
    assert "Nothing to add" in "".join(capsys.readouterr())


def test_carve_follow_up_needs_a_finished_run(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("TEST_BOOM", "interrupt")
    assert cli.main(_args(env)) != 0
    (env["rd"],) = _runs(env)
    capsys.readouterr()
    assert _carve(env, "--carve-level", "all") != 0
    assert "--resume" in "".join(capsys.readouterr())
    assert _carve({"rd": env["root"] / "nowhere"}, "--carve-level", "all") != 0


# ----- descriptions on request as a follow-up to a finished run (task 4M.7) -----

DESCRIBE_STUBS = """
import os
from forensic_analyze.api import Module, ModuleResult

def _row(ctx, kind, n):
    ctx.emit({
        "category": "images", "artifact_type": kind, "message": f"picture {n}",
        "derivation": "observed", "source_tool": "test", "tool_version": "1",
        "parser": "test", "path": f"/pictures/{n}.png",
    })

class Pictures(Module):
    name = "images"
    title = "Pictures"
    order = 60
    def run(self, ctx):
        _row(ctx, "screened", "a")
        return ModuleResult("ok", counts={"cleared": 4, "describe_on_request": 3})

class OnRequest(Module):
    name = "describe_more"
    title = "Descriptions on request"
    order = 120
    appends = True
    def run(self, ctx):
        asked = ctx.options["describe_more"]
        count = asked["count"] or 3
        for n in range(count):
            _row(ctx, "described_on_request", f"{asked['folder']}{n}")
        if os.environ.get("TEST_MORE") == "fail":
            return ModuleResult("failed", "the local model is not available")
        if os.environ.get("TEST_MORE") == "skip":
            from forensic_analyze import media, skipstep
            skipstep.request(ctx.run_dir)
            media.check_escalated(ctx)
        return ModuleResult("ok", counts={"described": count})
"""


@pytest.fixture
def sampled(carved: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """A finished, signed run whose picture step left three cleared pictures for later, a
    stand-in for the describe-more step, and how many pictures still wait."""
    env = carved
    shutil.rmtree(env["out"] / "cases")
    scope: dict[str, Any] = {}
    exec(DESCRIBE_STUBS, scope)  # noqa: S102
    mod = env["root"] / "mods" / "m_pictures.py"
    mod.write_text(DESCRIBE_STUBS + "\nMODULE = Pictures()\n")
    monkeypatch.setenv("AIRLOCK_EXTRA_MODULES", os.environ["AIRLOCK_EXTRA_MODULES"] + f":{mod}")
    monkeypatch.delenv("TEST_MORE", raising=False)
    env["waiting"] = [3]  # one number: always that many; more: one for each time it is asked

    def waiting(_run: Path, folder: str = "") -> list[None]:
        counts = env["waiting"]
        return [None] * (counts.pop(0) if len(counts) > 1 else counts[0])

    monkeypatch.setattr(images, "MORE", scope["OnRequest"]())
    monkeypatch.setattr(images, "undescribed", waiting)
    args = [a for a in _args(env) if a not in {"--preset", "quick"}]
    assert cli.main([*args, "--preset", "custom", "--modules", "inventory,images"]) == 0
    (env["rd"],) = _runs(env)
    return env


def _describe(env: dict[str, Any], *extra: str) -> int:
    return cli.main(["--describe-more", str(env["rd"]), "--sandbox", "none", "--yes", *extra])


@needs_openssl
def test_describe_more_adds_rows_after_the_others_and_signs_again(
    sampled: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    from forensic_analyze import homepage  # noqa: PLC0415

    rd = sampled["rd"]
    before = _rows(rd)
    doc = json.loads((rd / "run.json").read_text())
    config = doc["config"]
    assert config["describe_pictures"] == "sample" and "followups" not in doc
    home = homepage.home_path(rd).read_text(encoding="utf-8")
    assert "3 cleared pictures have no AI description yet" in home
    assert "AIRLOCK describe more pictures" in home

    sampled["waiting"][:] = [3, 1]  # before the follow-up, and what it leaves
    capsys.readouterr()
    assert _describe(sampled, "--describe-count", "2") == 0
    said = capsys.readouterr().out
    assert "Describe-more follow-up to run" in said and "signed again" in said
    assert "2 pictures were described; 1 cleared pictures still have no description" in said
    doc = json.loads((rd / "run.json").read_text())
    (first,) = doc["followups"]
    assert (first["kind"], first["status"], first["number"]) == ("describe", "ok", 1)
    assert (first["count"], first["folder"], first["waiting"], first["left"]) == (2, "", 3, 1)
    assert first["target_check"]["method"] == "serial_size_sample"
    assert first["stopped_early"] is False and first["module"]["findings"] == 2
    assert doc["status"] == "complete" and doc["config"] == config
    step = doc["modules"][-1]  # after every step of the run
    assert (step["name"], step["order"], step["findings"]) == ("describe_more", 120, 2)
    assert step["details"] == {"left": 1} and step["title"] == "Descriptions on request"
    rows = _rows(rd)
    # The earlier rows are there unchanged, ids included; the new rows come after them.
    assert rows[: len(before)] == before and len(rows) == len(before) + 2
    assert [r["artifact_type"] for r in rows[len(before) :]] == ["described_on_request"] * 2
    assert (rd / "outputs.sha256.prev-1").exists()
    assert signing.verify(rd) == []
    home = homepage.home_path(rd).read_text(encoding="utf-8")
    assert "1 cleared pictures have no AI description yet" in home

    # A second request, for a folder: its rows join the first one's, and the step's record
    # is their sum.
    sampled["waiting"][:] = [1, 0]
    assert _describe(sampled, "--describe-folder", "Users/u") == 0
    doc = json.loads((rd / "run.json").read_text())
    assert [f["status"] for f in doc["followups"]] == ["ok", "ok"]
    assert (doc["followups"][1]["count"], doc["followups"][1]["folder"]) == (None, "Users/u")
    step = doc["modules"][-1]
    assert (step["findings"], step["counts"]["described"], step["details"]) == (5, 5, {"left": 0})
    later = _rows(rd)
    assert later[: len(rows)] == rows and len(later) == len(rows) + 3
    assert (rd / "outputs.sha256.prev-2").exists()
    assert signing.verify(rd) == []
    assert "cleared pictures have no AI description" not in homepage.home_path(rd).read_text(
        encoding="utf-8"
    )


@needs_openssl
def test_describe_more_that_fails_keeps_the_earlier_rows(
    sampled: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    rd = sampled["rd"]
    assert _describe(sampled, "--describe-count", "1") == 0
    rows = _rows(rd)
    part = (rd / "modules" / "describe_more" / "findings.part.jsonl").read_bytes()
    monkeypatch.setenv("TEST_MORE", "fail")
    capsys.readouterr()
    assert _describe(sampled, "--describe-count", "2") == 1
    assert "did not finish cleanly" in capsys.readouterr().out
    doc = json.loads((rd / "run.json").read_text())
    assert doc["followups"][1]["status"] == "failed"
    assert "local model is not available" in doc["followups"][1]["error"]
    assert (rd / "modules" / "describe_more" / "findings.part.jsonl").read_bytes() == part
    assert _rows(rd) == rows and doc["modules"][-1]["findings"] == 1
    assert signing.verify(rd) == []  # recorded and signed, not left half done

    # A request the analyst stops part-way keeps the descriptions it made (task 4I.16).
    monkeypatch.setenv("TEST_MORE", "skip")
    assert _describe(sampled, "--describe-count", "2") == 0
    doc = json.loads((rd / "run.json").read_text())
    assert doc["followups"][2]["status"] == "ok" and doc["followups"][2]["stopped_early"] is True
    assert len(_rows(rd)) == len(rows) + 2 and doc["modules"][-1]["findings"] == 3
    assert signing.verify(rd) == []


@needs_openssl
def test_describe_more_is_refused_without_changing_the_run(
    sampled: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    rd, img = sampled["rd"], sampled["img"]
    before = _tree(rd)

    def refused(*extra: str) -> str:
        capsys.readouterr()
        assert _describe(sampled, *extra) != 0
        out = capsys.readouterr()
        assert _tree(rd) == before
        return out.out + out.err

    assert "1 or more" in refused("--describe-count", "0")
    data = img.read_bytes()
    img.write_bytes(b"\x12" + data[1:])
    assert "first and last MiB differ" in refused("--describe-count", "2")
    img.write_bytes(data)
    sampled["waiting"][0] = 0
    assert "no cleared picture of this run is waiting" in refused()
    assert "no cleared picture in that folder of this run" in refused("--describe-folder", "x")
    sampled["waiting"][0] = 3
    # A run whose picture step did not finish has nothing that is known to be cleared.
    doc = json.loads((rd / "run.json").read_text())
    saved = (rd / "run.json").read_bytes()
    next(m for m in doc["modules"] if m["name"] == "images")["status"] = "failed"
    (rd / "run.json").write_text(json.dumps(doc))
    before = _tree(rd)
    assert "picture step of this run did not finish" in refused()
    (rd / "run.json").write_bytes(saved)
    before = _tree(rd)
    # A run that does not verify as it stands is not added to, unless forced (logged).
    (rd / "modules" / "inventory" / "export" / "copy.bin").write_bytes(b"changed")
    before = _tree(rd)
    assert "Nothing was described" in refused("--describe-count", "1")
    assert _describe(sampled, "--describe-count", "1", "--force") == 0
    doc = json.loads((rd / "run.json").read_text())
    assert doc["followups"][0]["forced"] is True and signing.verify(rd) == []


@needs_openssl
def test_carving_is_refused_once_descriptions_were_made_on_request(
    sampled: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    """Carve rows come before the describe-more rows, so carving would renumber them."""
    rd = sampled["rd"]
    assert _describe(sampled, "--describe-count", "2") == 0
    before = _tree(rd)
    capsys.readouterr()
    assert _carve(sampled, "--carve-level", "index") != 0
    out = capsys.readouterr()
    assert "would renumber their findings" in out.out + out.err
    assert _tree(rd) == before and signing.verify(rd) == []


VIDEO_STUBS = """
class Videos(Module):
    name = "video"
    title = "Videos"
    order = 70
    def run(self, ctx):
        _row(ctx, "screen_sampled", "v")
        return ModuleResult("ok", counts={"sampled": 3})

class VideosOnRequest(Module):
    name = "describe_more"
    title = "Descriptions on request"
    order = 120
    appends = True
    def run(self, ctx):
        asked = ctx.options["video_more"]
        count = asked["count"] or 3
        for n in range(count):
            _row(ctx, "screened_on_request", f"{asked['folder']}v{n}")
        return ModuleResult("ok", counts={"videos_files": count, "videos_cleared": count})
"""


@needs_openssl
def test_sampled_videos_are_screened_on_request_in_the_same_step(
    sampled: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4N.11: the video follow-up adds its rows to the on-request step the picture one
    uses, so the earlier finding IDs stay whichever is asked first."""
    from forensic_analyze import homepage, videomore  # noqa: PLC0415

    env = sampled
    shutil.rmtree(env["out"] / "cases")
    scope: dict[str, Any] = {}
    exec(DESCRIBE_STUBS + VIDEO_STUBS, scope)  # noqa: S102
    mod = env["root"] / "mods" / "m_videos.py"
    mod.write_text(DESCRIBE_STUBS + VIDEO_STUBS + "\nMODULE = Videos()\n")
    monkeypatch.setenv("AIRLOCK_EXTRA_MODULES", os.environ["AIRLOCK_EXTRA_MODULES"] + f":{mod}")
    monkeypatch.setattr(video, "MORE", scope["VideosOnRequest"]())
    monkeypatch.setattr(video, "sampled_left", lambda _run, folder="": [None] * 3)
    args = [a for a in _args(env) if a not in {"--preset", "quick"}]
    custom = ["--preset", "custom", "--modules", "inventory,images,video"]
    assert cli.main([*args, *custom]) == 0
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    assert doc["config"]["video_screening"] == "quick"
    assert videomore.waiting(doc) == 3 and [r for r, _d in videomore.runs(env["out"])] == [rd]
    home = homepage.home_path(rd).read_text(encoding="utf-8")
    assert "3 videos were only sampled" in home and "AIRLOCK screen videos in full" in home
    before = _rows(rd)

    def more(*extra: str) -> int:
        return cli.main(["--video-more", str(rd), "--sandbox", "none", "--yes", *extra])

    counts = iter([3, 1])  # what waits before the follow-up, then what it leaves
    monkeypatch.setattr(video, "sampled_left", lambda _run, folder="": [None] * next(counts))
    capsys.readouterr()
    assert more("--video-count", "2") == 0
    said = capsys.readouterr().out
    assert "2 videos were screened over their whole length (2 cleared, 0 flagged" in said
    assert "1 sampled videos are still waiting" in said and "signed again" in said
    doc = json.loads((rd / "run.json").read_text())
    (first,) = doc["followups"]
    assert (first["kind"], first["status"], first["count"]) == ("video", "ok", 2)
    assert (first["waiting"], first["left"]) == (3, 1)
    step = doc["modules"][-1]
    assert (step["name"], step["order"], step["findings"]) == ("describe_more", 120, 2)
    assert step["details"] == {"videos_left": 1} and videomore.waiting(doc) == 1
    assert "1 videos were only sampled" in homepage.home_path(rd).read_text(encoding="utf-8")
    rows = _rows(rd)
    assert rows[: len(before)] == before and len(rows) == len(before) + 2
    assert signing.verify(rd) == []

    # The picture follow-up afterwards joins the same step: nothing above it moves, and each
    # follow-up's own count of what is left stays in the step's record.
    env["waiting"][:] = [3, 2]
    assert _describe({**env, "rd": rd}, "--describe-count", "1") == 0
    doc = json.loads((rd / "run.json").read_text())
    assert [f["kind"] for f in doc["followups"]] == ["video", "describe"]
    step = doc["modules"][-1]
    assert step["findings"] == 3 and step["details"] == {"left": 2, "videos_left": 1}
    assert step["counts"]["videos_cleared"] == 2 and step["counts"]["described"] == 1
    later = _rows(rd)
    assert later[: len(rows)] == rows and len(later) == len(rows) + 1
    assert signing.verify(rd) == []

    # Refused without changing the run: a number below 1, and nothing waiting.
    monkeypatch.setattr(video, "sampled_left", lambda _run, folder="": [])
    tree = _tree(rd)
    capsys.readouterr()
    assert more("--video-count", "0") != 0 and more() != 0
    out = capsys.readouterr()
    assert "1 or more" in out.out + out.err
    assert "no sampled video of this run is waiting" in out.out + out.err
    assert _tree(rd) == tree


def test_the_run_records_which_pictures_it_describes(sampled: dict[str, Any]) -> None:
    args = [a for a in _args(sampled) if a not in {"--preset", "quick"}]
    custom = ["--preset", "custom", "--modules", "inventory,images"]
    assert cli.main([*args, *custom, "--describe-pictures", "all"]) == 0
    (new,) = [r for r in _runs(sampled) if r != sampled["rd"]]  # the ids may share a second
    doc = json.loads((new / "run.json").read_text())
    assert doc["config"]["describe_pictures"] == "all"
    with pytest.raises(SystemExit):
        cli.main([*args, *custom, "--describe-pictures", "some"])


def test_the_menu_asks_which_run_and_how_many(
    sampled: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    from airlock_common import ui  # noqa: PLC0415
    from forensic_analyze import describemore  # noqa: PLC0415

    rd, out = sampled["rd"], sampled["out"]
    ((found, doc),) = describemore.runs(out)
    assert found == rd and describemore.waiting(doc) == 3
    shown: list[str] = []
    answers = {"choice": "number", "text": "2", "yes": True}

    def choice(_title: str, prompt: str, choices: Any, **_kw: Any) -> str:
        shown.extend([prompt, *(text for _value, text in choices)])
        return str(answers["choice"])

    monkeypatch.setattr(ui, "ask_choice", choice)
    monkeypatch.setattr(ui, "ask_text", lambda *_a, **_k: str(answers["text"]))
    monkeypatch.setattr(
        ui, "ask_yes_no", lambda _t, text, **_k: shown.append(text) or answers["yes"]
    )
    monkeypatch.setattr(ui, "info", lambda _t, text: shown.append(text))
    assert describemore.choose(out) == (rd, 2, "")
    assert "3 cleared pictures have no description yet" in shown[0]
    assert any(s.startswith("All 3 (") for s in shown)
    assert "Describe 2 pictures" in shown[-1] and "must be attached" in shown[-1]
    answers["text"] = "40"  # more than are waiting: all that are
    assert describemore.choose(out) == (rd, 3, "")
    answers["text"] = "lots"
    assert describemore.choose(out) is None and "not a number" in shown[-1]
    answers.update(choice="more")
    assert describemore.choose(out) == (rd, 3, "")  # the sample size, at most what waits
    answers.update(choice="all")
    assert describemore.choose(out) == (rd, None, "")
    answers.update(choice="folder", text="Users/u/Pictures")
    assert describemore.choose(out) == (rd, None, "Users/u/Pictures")
    sampled["waiting"][0] = 0
    assert describemore.choose(out) is None and "No cleared picture in that folder" in shown[-1]
    sampled["waiting"][0] = 3
    answers.update(choice="all", yes=False)
    assert describemore.choose(out) is None
    answers.update(choice="stop")
    assert describemore.choose(out) is None

    # The menu entry runs forensic-analyze --describe-more with no folder: it asks, then acts.
    picked: list[Any] = []
    monkeypatch.setattr(describemore, "choose", lambda root: picked.append(root) or (rd, 1, ""))
    assert cli.main(["--describe-more", "--output", str(out), "--sandbox", "none"]) == 0
    assert picked == [out.resolve()]
    doc = json.loads((rd / "run.json").read_text())
    assert doc["followups"][0]["count"] == 1 and doc["modules"][-1]["findings"] == 1
    # A run with nothing waiting is not offered.
    assert describemore.waiting(doc) == 3  # the stand-in still reports three
    doc["modules"][-1]["details"]["left"] = 0
    (rd / "run.json").write_text(json.dumps(doc))
    assert describemore.runs(out) == []
    monkeypatch.undo()


def test_a_run_without_a_sample_is_checked_by_its_whole_hash(carved: dict[str, Any]) -> None:
    """Runs from before 4H.7 recorded no sample: the target's full SHA-256 decides."""
    run = runner.Run.reopen(carved["rd"], [], notify=lambda _t: None, confirm=lambda _t: True)
    cand = runner.target_mod.resolve(str(carved["img"]))
    del run.doc["target"]["sample"]
    run.doc["hashes"] = {}
    with pytest.raises(runner.RunAborted, match="recorded no hash"):
        run._same_target(cand)
    digest = hashlib.sha256(carved["img"].read_bytes()).hexdigest()
    run.doc["hashes"] = {"after": {"sha256": digest}}
    assert run._same_target(cand) == {"method": "serial_size_sha256", "sha256": digest}
    run.doc["hashes"] = {"before": {"sha256": "0" * 64}}
    with pytest.raises(runner.RunAborted, match="SHA-256 differs"):
        run._same_target(cand)


def test_sample_hash_covers_both_ends(tmp_path: Path) -> None:
    mib = runner.SAMPLE_BYTES
    f = tmp_path / "t.img"
    f.write_bytes(b"a" * mib + b"m" * mib + b"z" * mib)
    whole = runner.sample_hash(str(f), 3 * mib)
    assert whole["sha256"] == hashlib.sha256(b"a" * mib + b"z" * mib).hexdigest()
    f.write_bytes(b"a" * mib + b"X" * mib + b"z" * mib)
    assert runner.sample_hash(str(f), 3 * mib) == whole  # a sample, not a hash of the target
    f.write_bytes(b"a" * mib + b"m" * mib + b"z" * (mib - 1) + b"y")
    assert runner.sample_hash(str(f), 3 * mib) != whole
    f.write_bytes(b"small")
    assert runner.sample_hash(str(f), 5)["sha256"] == hashlib.sha256(b"small").hexdigest()


@needs_openssl
def test_a_step_skipped_by_the_analyst_keeps_its_rows_and_the_run_goes_on(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task 4I.16."""
    from forensic_analyze import skipstep  # noqa: PLC0415

    monkeypatch.setenv("TEST_BOOM", "skip")
    assert cli.main(_args(env)) == 0
    (rd,) = _runs(env)
    doc = json.loads((rd / "run.json").read_text())
    mods = {m["name"]: m for m in doc["modules"]}
    assert mods["recycle_bin"]["status"] == "skipped"
    assert mods["recycle_bin"]["reason"] == skipstep.REASON
    assert mods["deletion_history"]["status"] == "ok"  # the run went on
    assert (rd / "modules" / "recycle_bin" / ".done").exists()  # not run again on resume
    assert not (rd / skipstep.MARKER).exists()
    rows = [json.loads(x) for x in (rd / "findings.jsonl").read_text().splitlines()]
    assert any(r["message"] == "found before the skip" for r in rows)
    assert "recycle_bin" in doc["summary"]["skipped"]


def test_skip_step_needs_a_run_that_is_going_on(
    env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    from forensic_analyze import skipstep  # noqa: PLC0415

    run = env["out"] / "cases" / "U-1" / "R-20261130T000000Z-aaaaaa"
    run.mkdir(parents=True)
    (run / "run.json").write_text("{}")
    assert cli.main(["--skip-step", str(run)]) == 2
    assert not (run / skipstep.MARKER).exists()
    (run / "forensic-analyze.pid").write_text("1")
    assert cli.main(["--skip-step", str(run)]) == 0
    assert (run / skipstep.MARKER).exists()


def test_no_silent_stretch_after_the_steps(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4J.2: on the 2026-12-01 run the export, the report and signing ran for 47 minutes
    with almost nothing on the screen. Each says what it does, then each part with its time."""
    bindir = env["root"] / "bin"
    bindir.mkdir()
    rep = bindir / "evidence-report"
    rep.write_text('#!/bin/sh\necho "<html>report</html>" > "$1/report.html"\n')
    rep.chmod(rep.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setattr(
        runner.shutil, "which", lambda name: str(rep) if name == "evidence-report" else None
    )
    beats: list[bool] = []
    real = runner.progress_mod.Tracker.__enter__

    def enter(self: Any) -> Any:
        beats.append(True)  # every phase runs with the heartbeat thread
        return real(self)

    monkeypatch.setattr(runner.progress_mod.Tracker, "__enter__", enter)
    assert cli.main(_args(env)) == 0
    out = capsys.readouterr().out
    for line in (
        "Writing the results: the findings file, the CSV, the case database",
        "findings.jsonl: ",
        "findings.csv: ",
        "case.sqlite: ",
        "Writing the report.",
        "Report done (",
        "Signing the results: every file of the run is hashed",
        "Signed (",
    ):
        assert line in out, line
    assert re.search(r"findings\.jsonl: [0-9,]+ rows \([0-9]+ s\)\.", out)
    # the steps, the drive hash(es), and each phase after them (results twice: before the
    # hash and after it, then the report and signing)
    assert len(beats) >= 4


@needs_openssl
def test_the_results_page_is_written_when_the_run_ends(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4J.4: the home and review pages are written beside the run after it is signed, the
    signed list does not include them, and the terminal prints the page's link."""
    from forensic_analyze import review  # noqa: PLC0415

    opened: list[Path] = []
    monkeypatch.setattr(cli.ui, "interactive", lambda: True)
    monkeypatch.delenv("AIRLOCK_NO_REVIEW_WINDOW", raising=False)
    monkeypatch.setattr(cli, "_offer_review", lambda _rd: None)
    import forensic_analyze.viewer as viewer_mod  # noqa: PLC0415

    monkeypatch.setattr(viewer_mod, "open_detached", lambda page, also_ro=(): opened.append(page))
    assert cli.main(_args(env)) == 0
    (rd,) = _runs(env)
    home = review.review_dir(rd) / "index.html"
    assert home.is_file() and (home.parent / review.REVIEW_NAME).is_file()
    out = capsys.readouterr().out
    assert f"Results page: {home.as_uri()}" in out
    assert opened == [home] and "Results page: opened in a window" in out
    assert "index.html" not in (rd / "outputs.sha256").read_text()
    assert signing.verify(rd) == []
    # Task 4K.1: the case record beside the runs, built from this signed run.
    rec = json.loads((rd.parent / "case.json").read_text(encoding="utf-8"))
    assert [r["run_id"] for r in rec["runs"] if r["used"]] == [rd.name]
    (drive,) = rec["drives"]
    assert drive["anchor"]["run_id"] == rd.name and drive["done"]
    case_page = rd.parents[2] / "review" / "U-1" / "index.html"  # task 4K.5
    assert rd.name in case_page.read_text(encoding="utf-8")


@needs_openssl
def test_a_second_run_on_the_case_records_what_it_builds_on(
    env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4K.2: the second run of a case on the same drive names the run it adds to, says
    which steps are done when they are given again by flag, and the case record lists both."""
    assert cli.main(_args(env)) == 0
    (first,) = _runs(env)
    assert json.loads((first / "run.json").read_text())["builds_on"] == []
    capsys.readouterr()
    assert cli.main(_args(env)) == 0
    second = next(r for r in _runs(env) if r != first)
    assert json.loads((second / "run.json").read_text())["builds_on"] == [first.name]
    assert "Case U-1 already has" in capsys.readouterr().out
    rec = json.loads((first.parent / "case.json").read_text(encoding="utf-8"))
    (drive,) = rec["drives"]
    assert drive["runs"] == [first.name, second.name]
    assert {s["run_id"] for s in drive["steps"].values()} == {second.name}  # the latest


def test_results_open_before_the_drive_hash(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4J.6: a drive read directly is hashed once, after the steps (9 hours on the
    2026-12-01 run). The results page and the review page are written and opened as soon as
    the steps are done, marked as waiting for the hash, and written again when it is signed."""
    from dataclasses import replace as dc_replace  # noqa: PLC0415

    from forensic_analyze import review  # noqa: PLC0415

    real_resolve = runner.target_mod.resolve
    monkeypatch.setattr(
        runner.target_mod, "resolve", lambda p: dc_replace(real_resolve(p), kind="device")
    )
    monkeypatch.setattr(runner.target_mod, "require_readonly", lambda _c: None)
    monkeypatch.setattr(runner.target_mod, "rotational", lambda _p: None)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)  # reading a drive needs root
    monkeypatch.setattr(cli.ui, "interactive", lambda: True)
    monkeypatch.delenv("AIRLOCK_NO_REVIEW_WINDOW", raising=False)
    monkeypatch.setattr(cli, "_offer_review", lambda _rd: None)
    seen: list[tuple[str, str, str]] = []

    def opened(page: Path, also_ro: Any = ()) -> None:
        hashed = json.loads((also_ro[0] / "run.json").read_text())["hashes"].get("after")
        seen.append((page.read_text(), (page.parent / review.REVIEW_NAME).read_text(),
                     "hashed" if hashed else "not hashed"))  # fmt: skip

    import forensic_analyze.viewer as viewer_mod  # noqa: PLC0415

    monkeypatch.setattr(viewer_mod, "open_detached", opened)
    assert cli.main(_args(env)) == 0
    (rd,) = _runs(env)
    assert json.loads((rd / "run.json").read_text())["hashes"]["passes"] == 1
    (first_home, first_review, when), (last_home, _last_review, _when) = seen
    assert when == "not hashed"
    assert "The drive is still being hashed" in first_home
    assert '"pending":true' in first_review
    assert "Complete at " in last_home and "still being hashed" not in last_home
    out = capsys.readouterr().out
    assert "Results page (drive hash still running): file://" in out
    # Task 4J.9: the hash is filled into those results in place, not written again in full.
    doc = json.loads((rd / "run.json").read_text())
    sha = doc["hashes"]["after"]["sha256"]
    assert doc["findings"]["filled_in_place"] is True and doc["findings"]["evidence_sha256"] == sha
    assert "Filling the drive's hash into the results" in out
    rows = (rd / "findings.jsonl").read_text().splitlines()
    assert rows and all(json.loads(r)["evidence_sha256"] == sha for r in rows)
    assert (
        hashlib.sha256((rd / "findings.jsonl").read_bytes()).hexdigest()
        == doc["findings"]["sha256"]
    )


@needs_openssl
def test_a_finished_run_takes_a_signed_clock_correction(
    env: dict[str, Any], capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4J.8: the times stay as recorded; the correction is a signed follow-up."""
    assert cli.main(_args(env)) == 0
    (rd,) = _runs(env)
    before = json.loads((rd / "run.json").read_text())
    argv = ["--clock-correction", str(rd), "--clock-offset", "+5h",
            "--clock-reason", "PC clock compared with a phone"]  # fmt: skip
    assert cli.main(argv) == 0
    doc = json.loads((rd / "run.json").read_text())
    rec = doc["followups"][-1]
    assert rec["kind"] == "clock_correction" and rec["offset_seconds"] == 18000.0
    assert rec["reason"] == "PC clock compared with a phone"
    start = dt.datetime.fromisoformat(before["clock"]["started_utc"].replace("Z", "+00:00"))
    fixed = dt.datetime.fromisoformat(rec["corrected"]["started_utc"].replace("Z", "+00:00"))
    assert fixed - start == dt.timedelta(hours=5)
    assert doc["clock"] == before["clock"] and doc["finished_utc"] == before["finished_utc"]
    assert signing.verify(rd) == []
    assert "Clock correction recorded as follow-up" in capsys.readouterr().out
    assert cli.main(["--clock-correction", str(rd), "--clock-offset", "5h",
                     "--clock-reason", "x"]) == runner.EXIT_USAGE  # fmt: skip


@needs_openssl
def test_the_menu_measures_the_clock_and_corrects_the_runs_it_was_off_for(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4K.8: "AIRLOCK correct a run's clock" runs --clock-correction with no folder. The
    PC's clock, 5 hours behind, is measured against a typed time; a run whose own check found
    nothing is ticked, one whose check already found the 5 hours is not."""
    from airlock_session import clockcheck  # noqa: PLC0415
    from forensic_analyze import clockfix  # noqa: PLC0415

    assert cli.main(_args(env)) == 0
    ahead = timeutil.iso(timeutil.utcnow() + dt.timedelta(hours=5))
    assert cli.main(_args(env, "--case-id", "U-2", "--reference-time", ahead)) == 0
    (unchecked,), (checked,) = _runs(env), _runs(env, "U-2")
    clockcheck.remember_zone("America/New_York")
    asked: dict[str, Any] = {}

    def text(_title: str, prompt: str, default: str = "", **_kw: Any) -> str:
        if "HH:MM" in prompt:
            true = timeutil.utcnow() + dt.timedelta(hours=5)
            return f"{true.astimezone(clockcheck.zone('America/New_York')):%H:%M}"
        return default

    def checklist(_title: str, prompt: str, choices: Any, **_kw: Any) -> list[str]:
        asked["prompt"], asked["choices"] = prompt, choices
        return [v for v, _d, on in choices if on]

    monkeypatch.setattr(cli.ui, "interactive", lambda: True)
    monkeypatch.setattr(cli.ui, "ask_text", text)
    monkeypatch.setattr(cli.ui, "ask_checklist", checklist)
    monkeypatch.setattr(cli.ui, "ask_yes_no", lambda *_a, **_k: True)
    capsys.readouterr()
    assert cli.main(["--clock-correction", "--output", str(env["out"])]) == 0
    assert "5 hours behind the true time" in asked["prompt"]
    ticks = {v: on for v, _d, on in asked["choices"]}
    assert ticks == {unchecked.name: True, checked.name: False}
    doc = json.loads((unchecked / "run.json").read_text())
    rec = doc["followups"][-1]
    assert rec["kind"] == "clock_correction" and rec["offset_seconds"] == 18000.0
    assert "when the phone read" in rec["reason"] and "corrected from the menu" in rec["reason"]
    assert signing.verify(unchecked) == []
    assert "followups" not in json.loads((checked / "run.json").read_text())
    assert f"{unchecked.name}: Clock correction recorded" in capsys.readouterr().out
    assert [d.name for d, _ in clockfix.runs(env["out"])] == [checked.name]  # done once


def _as_drive(monkeypatch: pytest.MonkeyPatch) -> None:
    """The test image treated as a drive read directly: hashed once, after the steps."""
    from dataclasses import replace as dc_replace  # noqa: PLC0415

    real_resolve = runner.target_mod.resolve
    monkeypatch.setattr(
        runner.target_mod, "resolve", lambda p: dc_replace(real_resolve(p), kind="device")
    )
    monkeypatch.setattr(runner.target_mod, "require_readonly", lambda _c: None)
    monkeypatch.setattr(runner.target_mod, "rotational", lambda _p: None)
    monkeypatch.setattr(cli.os, "geteuid", lambda: 0)


def test_a_resume_after_the_steps_does_not_write_the_results_again(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4J.10: on 2026-12-01 a run stopped during its hash spent 19.5 minutes on resume
    writing results nothing had changed. They are kept when the steps' rows are unchanged."""
    _as_drive(monkeypatch)
    real_hash = runner.Run._hash_drive
    calls = {"n": 0}

    def hash_once_stopped(self: Any, cand: Any, what: str) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise KeyboardInterrupt  # Ctrl+C twice during the hash
        return real_hash(self, cand, what)

    monkeypatch.setattr(runner.Run, "_hash_drive", hash_once_stopped)
    assert cli.main(_args(env)) == 130
    (rd,) = _runs(env)
    csv_before = (rd / "findings.csv").stat().st_mtime_ns
    capsys.readouterr()
    assert cli.main(["--resume", str(rd), "--sandbox", "none"]) == 0
    out = capsys.readouterr().out
    assert "The results written before the stop are unchanged: not written again." in out
    assert "Writing the results:" not in out
    log = (rd / "logs" / "run.jsonl").read_text()
    assert '"event":"results_reused"' in log and '"event":"hash_filled"' in log
    doc = json.loads((rd / "run.json").read_text())
    assert doc["status"] == "complete" and doc["findings"]["filled_in_place"] is True
    assert (rd / "findings.csv").stat().st_mtime_ns != csv_before  # only the hash filled in
    sha = doc["hashes"]["after"]["sha256"]
    rows = (rd / "findings.jsonl").read_text().splitlines()
    assert rows and all(json.loads(r)["evidence_sha256"] == sha for r in rows)


def test_changed_rows_are_written_again(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    _as_drive(monkeypatch)

    def stop(*_a: Any) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(runner.Run, "_hash_drive", stop)
    assert cli.main(_args(env)) == 130
    (rd,) = _runs(env)
    part = next((rd / "modules").glob("*/findings.part.jsonl"))
    part.write_bytes(part.read_bytes())  # rewritten: a new modification time
    r = runner.Run.resume(rd, None, notify=lambda _t: None, confirm=lambda _t: True)
    assert not r._results_unchanged("")
    r.doc["findings"]["state"] = r._results_state()
    assert r._results_unchanged("")
    assert not r._results_unchanged("ab" * 32)  # the drive's hash now known: not these rows


@needs_openssl
def test_a_later_run_checks_the_drive_against_the_case_anchor(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4K.3: the case's first full hash is its anchor; a later run checks the drive by
    serial, size and its first and last MiB and does not hash it again (9 h on the reference
    drive); a drive whose ends differ stops the run before any step; --drive-check full hashes."""
    from forensic_analyze import homepage  # noqa: PLC0415

    _as_drive(monkeypatch)
    # _as_drive fakes root for the whole os module; signing would then chown to root.
    monkeypatch.setattr(signing, "_root_only", lambda path, mode: Path(path).chmod(mode))
    hashed: list[str] = []
    real_hash = runner.Run._hash_drive
    monkeypatch.setattr(runner.Run, "_hash_drive",
                        lambda self, c, w: hashed.append(w) or real_hash(self, c, w))  # fmt: skip
    assert cli.main(_args(env)) == 0
    (first,) = _runs(env)
    anchor_sha = json.loads((first / "run.json").read_text())["hashes"]["after"]["sha256"]
    assert len(hashed) == 1
    capsys.readouterr()

    assert cli.main(_args(env)) == 0  # not interactive: the anchor is the default
    second = next(r for r in _runs(env) if r != first)
    doc = json.loads((second / "run.json").read_text())
    assert len(hashed) == 1, "the drive was hashed again"
    h = doc["hashes"]
    assert (h["method"], h["passes"], h["match"]) == ("anchor", 0, None)
    assert h["anchor"]["run_id"] == first.name and h["anchor"]["sha256"] == anchor_sha
    assert h["check"]["sample_sha256"] == doc["target"]["sample"]["sha256"]
    assert doc["integrity"]["ok"] is True and signing.verify(second) == []
    assert f"Same drive as the case's anchor run {first.name}" in capsys.readouterr().out
    rows = (second / "findings.jsonl").read_text().splitlines()
    assert rows and all(json.loads(r)["evidence_sha256"] == anchor_sha for r in rows)
    from evidence_report import render  # noqa: PLC0415

    (check, sha, _md5) = render._anchor_rows(h)
    said = f"Not hashed in this run: shown to be the drive hashed in run {first.name}"
    assert check[1].startswith(said) and "not unchanged contents" in check[1]
    assert sha == (f"SHA-256 in run {first.name}", anchor_sha)
    assert render._anchor_rows({"passes": 1}) == []
    home = homepage.home_path(second).read_text(encoding="utf-8")
    assert f"Drive not hashed again: shown to be the drive hashed in run {first.name}" in home
    rec = json.loads((first.parent / "case.json").read_text(encoding="utf-8"))
    assert rec["drives"][0]["anchor"]["run_id"] == first.name  # the anchor stays the first
    assert {r["run_id"]: r["drive_check"] for r in rec["runs"]}[second.name] == "anchor"

    assert cli.main([*_args(env), "--drive-check", "full"]) == 0
    assert len(hashed) == 2

    with env["img"].open("r+b") as fh:  # the drive's first MiB is not the anchor's
        fh.write(b"changed")
    assert cli.main(_args(env)) != 0
    last = sorted(_runs(env), key=lambda r: r.stat().st_mtime)[-1]
    assert json.loads((last / "run.json").read_text())["status"] != "complete"
    assert "does not match the case's anchor run" in capsys.readouterr().out
    assert len(hashed) == 2


@needs_openssl
def test_a_step_that_needs_the_file_list_reads_the_earlier_runs(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4K.4: with the file list done in an earlier run of the case (4K.2 leaves it
    unticked), a step that reads it gets that run's list, checked against its signature; when
    that list does not verify, the file list step runs first instead of the step finding
    nothing."""
    from forensic_analyze import inventory_index  # noqa: PLC0415

    _as_drive(monkeypatch)
    monkeypatch.setattr(signing, "_root_only", lambda path, mode: Path(path).chmod(mode))
    custom = ("--preset", "custom", "--modules")
    assert cli.main([*_args(env), *custom, "inventory,recycle_bin"]) == 0
    (first,) = _runs(env)
    monkeypatch.setenv("TEST_BOOM", "files")
    capsys.readouterr()
    assert cli.main([*_args(env), *custom, "recycle_bin"]) == 0
    second = next(r for r in _runs(env) if r != first)
    doc = json.loads((second / "run.json").read_text())
    assert doc["plan"]["planned"] == ["recycle_bin"]
    (src,) = doc["inputs_from"]
    assert (src["what"], src["run_id"], src["for"]) == ("file list", first.name, ["recycle_bin"])
    rows = [json.loads(x) for x in (second / "findings.jsonl").read_text().splitlines()]
    assert any(r["message"] == "files listed: 1" for r in rows)
    rel = "modules/inventory/files.jsonl"
    assert signing.listed_digests(second)[rel] == src["sha256"]  # signed in this run too
    assert f"The file list comes from run {first.name}" in capsys.readouterr().out

    for run in (first, second):  # no usable earlier list: the file list step runs first
        inventory_index.index_path(run).write_text("{}\n", encoding="utf-8")
    assert cli.main([*_args(env), *custom, "recycle_bin"]) == 0
    third = max(_runs(env), key=lambda r: r.stat().st_mtime_ns)
    doc = json.loads((third / "run.json").read_text())
    assert doc["plan"]["planned"] == ["inventory", "recycle_bin"] and "inputs_from" not in doc
    assert "The file list step runs first: recycle_bin read it" in capsys.readouterr().out


@needs_openssl
def test_closing_the_case_hashes_the_drive_and_compares_it_with_the_anchor(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Task 4K.7: closing runs no step, hashes the drive in full, compares it with the case's
    anchor, lists every run of the case and signs it; a changed drive is an integrity problem;
    a closed case starts again from the closing hash."""
    from evidence_report import render  # noqa: PLC0415
    from forensic_analyze import caserecord, homepage  # noqa: PLC0415

    _as_drive(monkeypatch)
    monkeypatch.setattr(signing, "_root_only", lambda path, mode: Path(path).chmod(mode))
    hashed: list[str] = []
    real_hash = runner.Run._hash_drive
    monkeypatch.setattr(runner.Run, "_hash_drive",
                        lambda self, c, w: hashed.append(w) or real_hash(self, c, w))  # fmt: skip
    assert cli.main(_args(env)) == 0
    assert cli.main(_args(env)) == 0  # checked against the anchor: not hashed
    first, second = sorted(_runs(env), key=lambda r: r.stat().st_mtime_ns)
    assert len(hashed) == 1
    capsys.readouterr()
    assert cli.main([*_args(env), "--close-case"]) == 0
    closer = max(_runs(env), key=lambda r: r.stat().st_mtime_ns)
    doc = json.loads((closer / "run.json").read_text())
    assert len(hashed) == 2 and doc["modules"] == [] and doc["plan"]["planned"] == []
    c = doc["closing"]
    assert c["match"] is True and c["anchor"]["run_id"] == first.name
    assert [r["run_id"] for r in c["runs"]] == [first.name, second.name]
    assert doc["integrity"]["ok"] is True and signing.verify(closer) == []
    assert "Case closed: the drive's hash matches the anchor run" in capsys.readouterr().out
    rows = dict(render._closing_rows(doc))
    assert "did not change from the first run to this one" in rows["Case closing"]
    assert f"{second.name} (anchor)" in rows["Runs of the case"]
    assert "Case closed" in homepage.home_path(closer).read_text(encoding="utf-8")
    (drive,) = caserecord.build(first.parent)["drives"]
    assert drive["closed"]["run_id"] == closer.name and drive["anchor"]["run_id"] == closer.name

    with env["img"].open("r+b") as fh:  # the drive changed after the case was closed
        fh.seek(30000)
        fh.write(b"changed")
    assert cli.main([*_args(env), "--close-case"]) != 0
    last = max(_runs(env), key=lambda r: r.stat().st_mtime_ns)
    doc = json.loads((last / "run.json").read_text())
    assert doc["closing"]["match"] is False and doc["integrity"]["ok"] is False
    assert "differs from the case's anchor" in " ".join(doc["integrity"]["problems"])
    assert "DIFFERS from the anchor" in dict(render._closing_rows(doc))["Case closing"]


def test_nothing_to_close_without_an_anchor(env: dict[str, Any]) -> None:
    """Task 4K.7: a case with no full hash of the drive cannot be closed."""
    assert cli.main([*_args(env), "--close-case"]) == 2
    assert _runs(env) == []
