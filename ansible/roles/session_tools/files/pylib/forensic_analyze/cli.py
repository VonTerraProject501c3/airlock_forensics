"""``forensic-analyze``: the guided analysis wizard (tasks 4C.1, 4C.18, 4C.22).

Every prompt has a flag, so the same code path serves the menus and the test suite::

    forensic-analyze --authority-ack --target /dev/sdb --preset standard \\
        --output /srv/airlock/output --examiner "J. Smith" --case-id C-1 --yes

    forensic-analyze --config /srv/airlock/output/cases/C-1/R-.../run.json --authority-ack --yes
    forensic-analyze --resume /srv/airlock/output/cases/C-1/R-...
    forensic-analyze --verify /srv/airlock/output/cases/C-1/R-...

Exit codes: 0 complete; 1 stopped (the message says why and what to do); 2 a flag or answer is
missing; 3 complete with integrity warnings (hash changed, write requests seen, copy unverified).
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import os
import sys
import tempfile
import time
from collections.abc import Callable, Iterator, Sequence
from pathlib import Path
from typing import Any

from airlock_common import jsonio, proc, sessionlog, timeutil, ui
from forensic_analyze import (
    carryover,
    carveplan,
    caserecord,
    cleanup,
    ctrlc,
    estimate,
    fsdetect,
    memonly,
    mode,
    output,
    presets,
    progress,
    runner,
    signing,
    skipstep,
)
from forensic_analyze import case as case_mod
from forensic_analyze import sandbox as sb
from forensic_analyze import target as target_mod
from forensic_analyze.context import TOOL_NAME
from forensic_analyze.modules import all_modules

TITLE = "forensic-analyze"


class UsageError(RuntimeError):
    """A value is missing or wrong. Exit code 2."""


def build_parser() -> argparse.ArgumentParser:  # noqa: PLR0915 - one statement per flag
    p = argparse.ArgumentParser(
        prog="forensic-analyze",
        description="Guided analysis of one drive or image. Every prompt has a flag.",
    )
    g = p.add_argument_group("what to analyse")
    g.add_argument("--target", help="device (/dev/sdb) or image file (E01, raw) to analyse")
    g.add_argument("--images-dir", help="folder with image files to offer in the target list")
    g.add_argument("--mode", choices=mode.MODES, help="direct (default) or image (copy first)")
    g.add_argument("--imager", choices=mode.IMAGERS, help="copy-first tool: ewf or ddrescue")
    g.add_argument("--output", help="output folder (default: the OUTPUT partition)")
    g.add_argument("--preset", choices=presets.PRESET_NAMES, help="quick, standard, full, custom")
    g.add_argument("--modules", help="comma-separated module names for --preset custom")
    g.add_argument(
        "--memory-only",
        action=argparse.BooleanOptionalAction,
        default=None,
        help="read, screen, hash and describe files in memory and keep only the records "
        "(default: keep copies on the output drive)",
    )
    g.add_argument(
        "--memory-spill",
        choices=memonly.SPILLS,
        help="with --memory-only, a file too big for memory: a temporary copy on the output "
        "drive deleted after its analysis (temp, the default) or left out (skip)",
    )
    g.add_argument(
        "--describe-pictures",
        choices=("sample", "all"),
        help="which cleared pictures the model describes in the run: sample (the default: on "
        "a drive with many pictures, about 1,000 of them, and the rest on request with "
        "--describe-more) or all. Every flagged picture that may be described always is",
    )
    g.add_argument(
        "--video-screening",
        choices=VIDEO_SCREENING,
        help="how the video step screens: quick (the default: about 20 key frames of each "
        "video; a video with none flagged is reported as sampled, never as cleared, and is "
        "handled as unscreened until --video-more screens it in full) or full (every video "
        "over its whole length, with transcripts and descriptions, in the run)",
    )
    g.add_argument(
        "--carve-level",
        choices=presets.CARVE_LEVELS,
        help="carve unused space for deleted files: no (default), index (list what is found, "
        "keep nothing), chosen (keep only the kinds named by --carve-pick) or all. No preset "
        "carves; refused when the output drive has not the room",
    )
    g.add_argument(
        "--carve-pick",
        help="for --carve-level chosen: comma-separated kinds of file to keep ("
        + ", ".join(presets.CARVE_FAMILIES)
        + ")",
    )
    g.add_argument("--bitlocker-key-file", help="file holding the BitLocker recovery key")
    g.add_argument(
        "--purge-exports",
        action="store_true",
        default=None,
        help="after the run, delete exported file copies and keep findings and the report",
    )
    g.add_argument(
        "--hash-before",
        action="store_true",
        default=None,
        help="read directly: also hash the target before the analysis (a second full read; "
        "by default it is hashed once, after)",
    )
    g.add_argument(
        "--drive-check",
        choices=("anchor", "full"),
        help="a drive this case hashed in full before: anchor checks it is the same drive "
        "(serial, size, its first and last MiB) and skips the full hash (the default); full "
        "hashes it again",
    )
    g.add_argument(
        "--close-case",
        action="store_true",
        default=None,
        help="close the case on this drive: no steps; hash the drive in full, compare it with "
        "the case's first full hash and sign a record of every run of the case",
    )
    c = p.add_argument_group("case record")
    c.add_argument("--case-id")
    c.add_argument("--exhibit-id")
    c.add_argument("--examiner")
    c.add_argument("--agency")
    c.add_argument("--authority-ref", help="warrant, order, or consent reference")
    c.add_argument("--notes")
    c.add_argument(
        "--authority-ack",
        action="store_true",
        help="confirm you have the owner's permission or legal authority to examine the drive",
    )
    c.add_argument(
        "--authority-kind",
        choices=("law-enforcement", "other"),
        help="who examines: law enforcement (warrant, court order) or other (default other); "
        "self-declared and recorded. Only law enforcement may view a flagged file on purpose",
    )
    c.add_argument(
        "--reference-time", help="time from a trusted clock, UTC, e.g. 2026-11-15T14:03:00Z"
    )
    c.add_argument("--reference-source", help="where the reference time came from")
    b = p.add_argument_group("hardware write blocker")
    b.add_argument("--write-blocker", choices=target_mod.BLOCKER_ANSWERS)
    b.add_argument("--blocker-make")
    b.add_argument("--blocker-model")
    b.add_argument("--blocker-firmware")
    b.add_argument("--blocker-report-url", help="link to the blocker's NIST CFTT or DHS report")
    r = p.add_argument_group("run control")
    r.add_argument("--yes", action="store_true", help="answer yes to every confirmation")
    r.add_argument("--config", help="replay the configuration from an earlier run.json")
    r.add_argument("--resume", metavar="RUN_DIR", help="continue an interrupted run")
    r.add_argument("--dry-run", action="store_true", help="show the plan, analyse nothing")
    r.add_argument(
        "--sandbox", choices=("bwrap", "systemd-run", "unshare", "none"), help=argparse.SUPPRESS
    )
    t = p.add_argument_group("other actions")
    t.add_argument("--list-targets", action="store_true", help="list drives and images, then exit")
    t.add_argument("--list-modules", action="store_true", help="list modules on this build")
    t.add_argument("--verify", metavar="RUN_DIR", help="check a run's hashes and signature")
    t.add_argument(
        "--purge-run", metavar="RUN_DIR", help="purge exported copies from a finished run"
    )
    t.add_argument(
        "--skip-step",
        metavar="RUN_DIR",
        help="skip the step a running run is on; what it found is kept and the run goes on",
    )
    t.add_argument(
        "--clock-correction",
        metavar="RUN_DIR",
        nargs="?",
        const="",
        help="record that the PC's clock was off during a finished run (--clock-offset, "
        "--clock-reason); the report says how to correct its times and the run is signed again. "
        "With no RUN_DIR it measures the PC's clock against a typed time and asks which runs",
    )
    t.add_argument(
        "--carve",
        metavar="RUN_DIR",
        help="carve as a follow-up to a finished run, with its target attached: on a run that "
        "was not carved give --carve-level; on a run with a carve index name what to keep "
        "with --carve-pick (kinds) or --carve-id (entries). The run is signed again",
    )
    t.add_argument(
        "--describe-more",
        metavar="RUN_DIR",
        nargs="?",
        const="",
        help="describe cleared pictures a finished run left for later, with its target "
        "attached: about --describe-count more, those in --describe-folder, or (neither) all "
        "of them. The run is signed again. With no RUN_DIR it asks which run and how many",
    )
    t.add_argument(
        "--describe-count",
        metavar="N",
        type=int,
        help="with --describe-more: describe about N more pictures, in the order the run "
        "picked its sample",
    )
    t.add_argument(
        "--describe-folder",
        metavar="FOLDER",
        help="with --describe-more: only pictures in this folder of the drive and below it",
    )
    t.add_argument(
        "--video-more",
        metavar="RUN_DIR",
        nargs="?",
        const="",
        help="screen videos a finished run only sampled over their whole length, with a "
        "transcript and a description of each cleared one, with its target attached: about "
        "--video-count of them, those in --video-folder, or (neither) all of them. The run is "
        "signed again. With no RUN_DIR it asks which run and how many",
    )
    t.add_argument(
        "--video-count",
        metavar="N",
        type=int,
        help="with --video-more: screen about N more videos",
    )
    t.add_argument(
        "--video-folder",
        metavar="FOLDER",
        help="with --video-more: only videos in this folder of the drive and below it",
    )
    t.add_argument(
        "--open",
        metavar="RUN_DIR",
        help="open the file behind one finding (--finding F-000123) of a finished run in a viewer "
        "with no network; unflagged files only. The file is copied out of the target read-only, "
        "checked against the run's hash, recorded in run.json, and the run is signed again",
    )
    t.add_argument("--finding", metavar="FINDING_ID", help="the finding whose file --open shows")
    t.add_argument(
        "--clock-offset",
        metavar="AMOUNT",
        help="with --clock-correction: how far the PC's clock was off, with a sign: +5h when it "
        "was 5 hours behind the true time, -30m when 30 minutes ahead",
    )
    t.add_argument(
        "--clock-reason",
        metavar="TEXT",
        help="with --clock-correction: how the difference was found (e.g. compared with a phone)",
    )
    t.add_argument(
        "--view-flagged",
        action="store_true",
        help="with --open: view a file screening flagged, on purpose, after a warning; only for "
        "a run whose recorded authority is law enforcement; the view is recorded (task 4H.15)",
    )
    t.add_argument(
        "--confirm-view",
        metavar="FINDING_ID",
        help="with --view-flagged and no terminal: the finding ID typed back, to confirm",
    )
    t.add_argument(
        "--carve-id",
        action="append",
        metavar="ID[,ID]",
        help="with --carve: entries of the run's carve index to keep (their 'id')",
    )
    t.add_argument(
        "--force",
        action="store_true",
        help="with --purge-run or --carve: go on and re-sign even if the run already fails "
        "--verify (logged)",
    )
    return p


def say(text: str) -> None:
    print(text, flush=True)


# -- prompt helpers ----------------------------------------------------------------------------


def _interactive(args: argparse.Namespace) -> bool:
    return ui.interactive() and not args.yes


def _text(
    args: argparse.Namespace, value: str | None, title: str, prompt: str, *, default: str, flag: str
) -> str:
    if value is not None:
        return value
    if _interactive(args):
        return ui.ask_text(title, prompt, default, flag=flag)
    return default


# -- steps -------------------------------------------------------------------------------------


def authority(
    args: argparse.Namespace, session: dict[str, dict[str, Any]] | None = None
) -> case_mod.AuthorityAck:
    prior = (session or {}).get("authority")
    if args.authority_ack:
        ack = case_mod.AuthorityAck(True, timeutil.iso(), "flag")
    elif prior:
        # Session start asked for the drives used in this session; not asked again.
        ack = case_mod.AuthorityAck(True, timeutil.iso(), "session")
        say(f"Authority: confirmed at session start ({prior.get('ts', '')}).")
    elif _interactive(args):
        ui.info("Authority to examine", case_mod.AUTHORITY_TEXT)
        if not ui.ask_yes_no(
            "Authority to examine",
            "Do you have the owner's permission or legal authority to examine this drive?",
            flag="--authority-ack",
        ):
            sessionlog.log_event(TOOL_NAME, "authority_declined")
            raise runner.RunAborted(
                "Stopped: no permission or authority confirmed. Nothing was read."
            )
        ack = case_mod.AuthorityAck(True, timeutil.iso(), "prompt")
    else:
        raise UsageError(
            "Authority not confirmed. Pass --authority-ack once you have the owner's permission "
            "or legal authority."
        )
    ack.kind = _authority_kind(args, prior)
    sessionlog.log_event(
        TOOL_NAME,
        "authority_ack",
        via=ack.via,
        text_sha256=ack.text_sha256,
        session_ack_ts=(prior or {}).get("ts", "") if ack.via == "session" else "",
        kind=ack.kind,
    )
    return ack


def _authority_kind(args: argparse.Namespace, prior: dict[str, Any] | None) -> str:
    """The flag, else the session's answer, else asked (default no), else "other"."""
    if args.authority_kind:
        return case_mod.authority_kind(args.authority_kind)
    from_session = case_mod.authority_kind(str((prior or {}).get("kind") or ""))
    if from_session:
        say(f"Authority kind: {from_session.replace('_', ' ')} (from session start).")
        return from_session
    if _interactive(args):
        yes = ui.ask_yes_no(
            "Who examines",
            case_mod.AUTHORITY_KIND_QUESTION,
            default=False,
            flag="--authority-kind law-enforcement",
        )
        return "law_enforcement" if yes else "other"
    return "other"


def _same_case_as_last_time(args: argparse.Namespace, last: dict[str, str]) -> bool:
    """Offer the previous run's case details once instead of asking for each again."""
    given = (args.examiner, args.case_id, args.authority_ref, args.agency)
    if not last or any(v is not None for v in given) or not _interactive(args):
        return False
    shown = "; ".join(
        f"{label}: {last.get(key) or '(none)'}"
        for label, key in (
            ("Examiner", "examiner"),
            ("Agency", "agency"),
            ("Case", "case_id"),
            ("Authority reference", "authority_ref"),
        )
    )
    return ui.ask_yes_no(
        "Case",
        f"Same case details as last time? {shown}. Answer no to change any of them.",
        default=True,
        flag="--case-id",
    )


def case_fields(
    args: argparse.Namespace, base: dict[str, Any], last: dict[str, str] | None = None
) -> dict[str, str]:
    defaults = case_mod.case_defaults()
    if not base and last:
        if _same_case_as_last_time(args, last):
            exhibit = _text(
                args,
                args.exhibit_id,
                "Exhibit",
                "Exhibit ID for this drive:",
                default="",
                flag="--exhibit-id",
            )
            return {
                "examiner": last.get("examiner", "").strip(),
                "case_id": case_mod.safe_id(last.get("case_id", "")),
                "exhibit_id": case_mod.safe_id(exhibit, what="exhibit ID")
                if exhibit.strip()
                else "",
                "authority_ref": last.get("authority_ref", "").strip(),
                "notes": (args.notes or "").strip(),
                "agency": last.get("agency", "").strip(),
            }
        base = dict(last)
    examiner = _text(
        args,
        args.examiner,
        "Examiner",
        "Examiner name (recorded in every output):",
        default=base.get("examiner") or defaults.get("examiner", ""),
        flag="--examiner",
    )
    case_id = _text(
        args,
        args.case_id,
        "Case",
        "Case ID:",
        default=base.get("case_id") or case_mod.default_case_id(defaults),
        flag="--case-id",
    )
    exhibit = _text(
        args,
        args.exhibit_id,
        "Exhibit",
        "Exhibit ID:",
        default=base.get("exhibit_id", ""),
        flag="--exhibit-id",
    )
    authority_ref = _text(
        args,
        args.authority_ref,
        "Authority",
        "Authority reference (warrant, order, or consent number):",
        default=base.get("authority_ref", ""),
        flag="--authority-ref",
    )
    notes = _text(
        args,
        args.notes,
        "Notes",
        "Notes (optional):",
        default=base.get("notes", ""),
        flag="--notes",
    )
    agency = (
        args.agency if args.agency is not None else base.get("agency") or defaults.get("agency", "")
    )
    return {
        "examiner": examiner.strip(),
        "case_id": case_mod.safe_id(case_id),
        "exhibit_id": case_mod.safe_id(exhibit, what="exhibit ID") if exhibit.strip() else "",
        "authority_ref": authority_ref.strip(),
        "notes": notes.strip(),
        "agency": agency.strip(),
    }


def _clock_from_session(prior: dict[str, Any]) -> case_mod.ClockRecord:
    """The session start's clock check, applied now (its offset is reference minus system)."""
    now = timeutil.utcnow()
    offset = float(prior.get("offset_seconds") or 0.0)
    ref = now + dt.timedelta(seconds=offset)
    how = (
        "system time confirmed against a trusted clock"
        if prior.get("status") == "confirmed"
        else f"reference from {prior.get('reference_source') or 'a trusted clock'}"
    )
    rec = case_mod.clock_record(
        timeutil.iso(ref), f"session start {prior.get('ts', '')}: {how}", system_now=now
    )
    say(f"Clock: checked at session start ({how}; offset {offset:+.0f} s).")
    return rec


def clock(
    args: argparse.Namespace, session: dict[str, dict[str, Any]] | None = None
) -> case_mod.ClockRecord:
    ref = args.reference_time
    src = args.reference_source or ""
    prior = (session or {}).get("clock")
    if ref is None and prior:
        return _clock_from_session(prior)
    if ref is None and _interactive(args):
        ref = ui.ask_text(
            "Clock check",
            "Enter the time from a trusted clock in UTC (for example 2026-11-15T14:03:00Z), "
            "or leave empty to skip. The system time is never changed.",
            "",
            flag="--reference-time",
        )
        if ref:
            src = ui.ask_text(
                "Clock check", "Where did that time come from?", "phone", flag="--reference-source"
            )
    now = timeutil.utcnow()
    try:
        return case_mod.clock_record(ref or "", src, system_now=now)
    except case_mod.CaseError as exc:
        raise UsageError(str(exc)) from exc


def blocker(
    args: argparse.Namespace,
    base: dict[str, Any],
    session: dict[str, dict[str, Any]] | None = None,
) -> target_mod.BlockerRecord:
    answer = args.write_blocker or (base.get("write_blocker") if args.config else None)
    via = "flag"
    prior = (session or {}).get("blocker")
    if answer is None and prior:
        answer, via = str(prior["answer"]), "session"
        if args.blocker_model is None and prior.get("model"):
            base = {**base, "blocker_model": prior["model"]}
        say(f"Write blocker: '{answer}', as answered at session start.")
    if answer is None and _interactive(args):
        ui.info("Hardware write blocker", target_mod.ADVISORY_TEXT)
        answer = ui.ask_choice(
            "Hardware write blocker",
            "Is the evidence drive connected through a hardware write blocker?",
            [("yes", "Yes"), ("no", "No"), ("unknown", "I do not know")],
            default="unknown",
            flag="--write-blocker",
        )
        via = "prompt"
    elif answer is None:
        say(target_mod.ADVISORY_TEXT.replace("\n\n", " "))
    details = {
        "make": args.blocker_make
        if args.blocker_make is not None
        else base.get("blocker_make", ""),
        "model": args.blocker_model
        if args.blocker_model is not None
        else base.get("blocker_model", ""),
        "firmware": args.blocker_firmware
        if args.blocker_firmware is not None
        else base.get("blocker_firmware", ""),
        "report_url": args.blocker_report_url
        if args.blocker_report_url is not None
        else base.get("blocker_report_url", ""),
    }
    if answer == "yes" and via == "prompt":
        details["make"] = ui.ask_text("Write blocker", "Make:", details["make"])
        details["model"] = ui.ask_text("Write blocker", "Model:", details["model"])
        details["firmware"] = ui.ask_text("Write blocker", "Firmware version:", details["firmware"])
        details["report_url"] = ui.ask_text(
            "Write blocker",
            "Link to its CFTT or DHS test report (optional):",
            details["report_url"],
        )
    try:
        return target_mod.blocker_record(answer, via=via, **details)
    except target_mod.TargetError as exc:
        raise UsageError(str(exc)) from exc


def pick_target(args: argparse.Namespace, base: dict[str, Any]) -> target_mod.Candidate:
    path = args.target or base.get("target")
    images_dir = (
        Path(args.images_dir or base.get("images_dir") or "")
        if (args.images_dir or base.get("images_dir"))
        else None
    )
    if not path:
        if not _interactive(args):
            raise UsageError("No target given. Pass --target /dev/sdX or --target IMAGE.")
        cands = target_mod.candidates(images_dir)
        if not cands:
            raise runner.RunAborted(
                "No evidence drive or image found. Plug in the drive (through a write blocker "
                "if you have one) or pass --images-dir, then try again."
            )
        path = ui.ask_choice(
            "Evidence",
            "Which drive or image should be analysed? (The AIRLOCK drive is never listed.)",
            [(c.path, c.label()) for c in cands],
            flag="--target",
        )
    try:
        cand = target_mod.resolve(path)
        target_mod.require_readonly(cand)
    except target_mod.TargetError as exc:
        raise runner.RunAborted(str(exc)) from exc
    return cand


def confirm_target(args: argparse.Namespace, cand: target_mod.Candidate) -> None:
    if args.yes:
        return
    if not ui.interactive():
        raise UsageError(f"Confirm the target: pass --yes with --target {cand.path} exactly.")
    if not ui.confirm_typed(
        "Confirm the evidence", f"Analyse {cand.path}: {cand.label()}", cand.name
    ):
        raise runner.RunAborted("Stopped: the name typed did not match. Nothing was read.")


def pick_mode(args: argparse.Namespace, base: dict[str, Any]) -> tuple[str, str]:
    m = args.mode or base.get("mode")
    if m is None:
        m = (
            ui.ask_choice(
                "Mode",
                "How should the drive be read?",
                [
                    ("direct", "Read directly (default, no copy kept)"),
                    ("image", "Copy first, then analyse the copy (needs a large output drive)"),
                ],
                default="direct",
                flag="--mode",
            )
            if _interactive(args)
            else "direct"
        )
    imager = args.imager or base.get("imager") or "ewf"
    if m == "image" and args.imager is None and not base.get("imager") and _interactive(args):
        imager = ui.ask_choice(
            "Copy tool",
            "Which copy tool?",
            [
                ("ewf", "E01 with ewfacquire"),
                ("ddrescue", "ddrescue with a map file, for weak drives"),
            ],
            default="ewf",
            flag="--imager",
        )
    return m, imager


def pick_drive_check(
    args: argparse.Namespace,
    base: dict[str, Any],
    cand: target_mod.Candidate,
    mode_name: str,
    drive: dict[str, Any] | None,
) -> str:
    """Task 4K.3: how a drive the case hashed in full before is checked. Asked only when the
    case has that hash (its anchor) and the drive is read directly; the default is the anchor."""
    given = getattr(args, "drive_check", None) or base.get("drive_check")
    anchor = (drive or {}).get("anchor")
    if not anchor or cand.kind != "device" or mode_name != "direct":
        return given or "full"
    if given:
        return given
    if not _interactive(args):
        return "anchor"
    secs = anchor.get("duration_s")
    took = progress.duration_text(float(secs)) if secs else "as long as last time"
    return ui.ask_choice(
        "Checking the drive",
        f"This case hashed this drive in full in run {anchor['run_id']}. This run can check "
        "that it is the same drive and skip the full hash; closing the case hashes it again "
        "and shows whether it changed across all the runs.",
        [
            ("anchor", "Check it is the same drive (seconds): serial, size, first and last MiB"),
            ("full", f"Hash it in full again ({took})"),
        ],
        default="anchor",
        flag="--drive-check",
    )


def pick_output(args: argparse.Namespace, base: dict[str, Any]) -> Path:
    default = str(output.default_root())
    value = args.output or base.get("output")
    if not value:
        value = _text(
            args,
            None,
            "Output",
            "Where should results go? (default: the drive's OUTPUT partition; use "
            "evidence-unlock-output first for another drive)",
            default=default,
            flag="--output",
        )
    return Path(value).resolve()


def pick_preset(
    args: argparse.Namespace,
    base: dict[str, Any],
    available: list[str],
    size_bytes: int = 0,
    done: dict[str, str] | None = None,
) -> tuple[str, list[str]]:
    """The steps to run. Given by flag or replayed config: as given. Asked (task 4I.10): a quick
    selection, then the checklist of every step, ticked from it, each line saying what the step
    finds, what it writes and a rough time for this drive; the ticks decide. Task 4K.2: steps
    the case has already done on this drive (``done``) start unticked and say where they are."""
    done = done or {}
    preset = args.preset or base.get("preset")
    mods = (
        [m for m in (args.modules or "").split(",") if m.strip()]
        if args.modules
        else list(base.get("modules") or [])
    )
    if preset is None and _interactive(args):
        return _ask_steps(available, size_bytes, done=done)
    preset = preset or "quick"
    if preset == "custom" and not mods:
        if not _interactive(args):
            raise UsageError("--preset custom needs --modules a,b,c")
        return _ask_steps(available, size_bytes, start="none", done=done)
    return preset, [m.strip() for m in mods]


def _ask_steps(
    available: list[str], size_bytes: int, start: str = "", done: dict[str, str] | None = None
) -> tuple[str, list[str]]:
    done = done or {}
    if done:
        ui.info(
            "This case already has",
            "This drive was examined before in this case. Steps already done start unticked; "
            "tick one to do it again (for example after a tool update):\n\n"
            + "\n".join(f"  {n}: {where}" for n, where in sorted(done.items())),
        )
    if not start:
        start = ui.ask_choice(
            "What to look at",
            "Start from a quick selection. The next screen lists every step with what it finds, "
            "what it writes and how fast it is; tick or untick any of them there.",
            [(n, presets.QUICK_HELP[n]) for n in presets.QUICK_SELECTIONS],
            default="quick",
            flag="--preset",
        )
    ticked = set(presets.PRESETS.get(start, ())) - set(done)
    choices = [
        (n, presets.step_line(n) + (f" [{done[n]}]" if n in done else ""), n in ticked)
        for n in available
        if n != presets.CARVE
    ]
    while True:
        mods = ui.ask_checklist(
            "Steps",
            "Tick the steps to run (carving is asked next, on its own):",
            choices,
            flag="--modules",
        )
        if mods:
            preset = presets.preset_of(mods, start)
            return preset, ([] if preset != "custom" else mods)
        ui.info("Steps", "Tick at least one step.")


def carve_numbers(
    spaces: Sequence[carveplan.VolumeSpace], chk: output.OutputCheck
) -> tuple[str, dict[str, bool]]:
    """The text of the carving step and, for each level, whether the output drive has room."""
    total = carveplan.total_bytes(spaces)
    lines = ["Unused space to search: " + target_mod.human_size(total)]
    lines += ["  " + s.describe() for s in spaces]
    lines.append(
        f"Room on the output drive: {target_mod.human_size(chk.free_bytes)} free, of which the "
        f"rest of this run may use about {target_mod.human_size(chk.needed_bytes)}."
    )
    fits: dict[str, bool] = {}
    for level in presets.CARVE_LEVELS:
        if level == "no":
            continue
        est = presets.carve_estimate(level, total, carveplan.copied_bytes(spaces))
        fits[level] = est.output_bytes + chk.needed_bytes <= chk.free_bytes
        hours, mins = divmod(round(est.minutes), 60)
        span = f"{hours} h {mins} min" if hours else f"{mins} min"
        lines.append(
            f"Level '{level}': about {span} more, and about "
            f"{target_mod.human_size(est.output_bytes)} on the output drive"
            + ("." if fits[level] else ": NOT ENOUGH ROOM, so it cannot be chosen.")
        )
    return "\n".join(lines), fits


def pick_carve(
    args: argparse.Namespace,
    base: dict[str, Any],
    cand: target_mod.Candidate,
    chk: output.OutputCheck,
    *,
    sandbox: str = "",
) -> str:
    """The carving step (task 4H.4): asked on its own, default no, refused without room. The
    unused space is measured only when the analyst asks to see the levels (task 4I.14)."""
    level = args.carve_level or base.get("carve")
    if level is not None and level not in presets.CARVE_LEVELS:
        raise UsageError(f"carve level {level!r}: use {', '.join(presets.CARVE_LEVELS)}")
    if level == "no" or (level is None and not _interactive(args)):
        return "no"
    if level is None:
        # Task 4I.14: measure only when the analyst wants the carving choices.
        first = ui.ask_choice(
            "Carving",
            "Carving searches the drive's unused space for deleted files the file system no "
            "longer lists. It is slow and is in no preset. To see what it would take, AIRLOCK "
            "first measures the unused space (a few minutes on a large drive).",
            [
                ("no", "Do not carve"),
                ("measure", "Measure the unused space and choose a carving level"),
            ],
            default="no",
            flag="--carve-level",
        )
        if first == "no":
            return "no"
        say("Measuring the unused space of the drive (this can take a few minutes) ...")
    with _evidence(cand, sandbox) as (handle, tool, work, _sandbox):
        volumes = fsdetect.detect(handle.path, tool=tool, workdir=work, size_bytes=cand.size_bytes)
        spaces = carveplan.measure(handle.path, volumes, tool=tool, workdir=work)
    if not spaces:
        text = "Carving: no volume on this target has a file system the carver can be run on."
        if level is not None:
            raise runner.RunAborted(text + " Run again without --carve-level.")
        say(text)
        return "no"
    numbers, fits = carve_numbers(spaces, chk)
    if level is not None:
        if not fits[level]:
            raise runner.RunAborted(
                f"Carving (level '{level}') was refused: the output drive has not the room.\n"
                f"{numbers}\nUse a larger output drive, or run without carving."
            )
        return str(level)
    intro = (
        "Carving searches the drive's unused space for deleted files. It is slow, it is in no "
        "preset, and it runs only if you choose it here."
    )
    offered = [lv for lv in presets.CARVE_LEVELS if lv == "no" or fits[lv]]
    if offered == ["no"]:
        ui.info("Carving", f"{intro}\n\n{numbers}\n\nThis run goes on without carving.")
        return "no"
    return ui.ask_choice(
        "Carving",
        f"{intro}\n\n{numbers}",
        [(lv, presets.CARVE_HELP[lv]) for lv in offered],
        default="no",
        flag="--carve-level",
    )


def pick_carve_kinds(args: argparse.Namespace, base: dict[str, Any], level: str) -> list[str]:
    """Level ``chosen`` (task 4H.6): the kinds of find to keep, in the carver's family order."""
    given = getattr(args, "carve_pick", None)
    if level != "chosen":
        if given:
            raise UsageError("--carve-pick goes with --carve-level chosen")
        return []
    last = base.get("carve_pick") or []
    asked = args.carve_level is None and base.get("carve") is None and _interactive(args)
    if given is None and not asked:
        given = ",".join(str(k) for k in last)
    if given is not None:
        kinds = [k.strip() for k in str(given).split(",") if k.strip()]
        unknown = [k for k in kinds if k not in presets.CARVE_FAMILIES]
        if unknown or not kinds:
            raise UsageError(
                "carve level 'chosen' needs --carve-pick with one or more of "
                + ", ".join(presets.CARVE_FAMILIES)
                + (f" (not {', '.join(unknown)})" if unknown else "")
            )
        return [k for k in presets.CARVE_FAMILIES if k in kinds]
    return ui.ask_checklist(
        "Carving",
        "Which kinds of file found in unused space should be kept? Everything found is "
        "listed either way; only the kinds ticked here are written to the output drive.",
        [(k, f"Keep carved {k}", k in last) for k in presets.CARVE_FAMILIES],
        flag="--carve-pick",
    )


def _kinds(given: str) -> list[str]:
    kinds = [k.strip() for k in given.split(",") if k.strip()]
    unknown = [k for k in kinds if k not in presets.CARVE_FAMILIES]
    if unknown or not kinds:
        raise UsageError(
            "--carve-pick takes one or more of "
            + ", ".join(presets.CARVE_FAMILIES)
            + (f" (not {', '.join(unknown)})" if unknown else "")
        )
    return [k for k in presets.CARVE_FAMILIES if k in kinds]


def _ask_kinds(text: str) -> list[str]:
    return ui.ask_checklist(
        "Carving",
        text,
        [(k, f"Keep carved {k}", False) for k in presets.CARVE_FAMILIES],
        flag="--carve-pick",
    )


def carve_request(args: argparse.Namespace, state: str) -> runner.CarveRequest:
    """What ``--carve RUN_DIR`` is to do, from the flags or asked (task 4H.7)."""
    ids = [i.strip() for part in args.carve_id or [] for i in part.split(",") if i.strip()]
    pick = _kinds(args.carve_pick) if args.carve_pick is not None else []
    if state == "none":
        if ids:
            raise UsageError("--carve-id needs a run with a carve index; this run was not carved")
        levels = [lv for lv in presets.CARVE_LEVELS if lv != "no"]
        level = args.carve_level
        if level is None:
            if not _interactive(args):
                raise UsageError(f"--carve needs --carve-level ({', '.join(levels)})")
            level = ui.ask_choice(
                "Carving",
                "This run was not carved. Carving searches the drive's unused space for "
                "deleted files; a volume the output drive has no room for is skipped.",
                [(lv, presets.CARVE_HELP[lv]) for lv in levels],
                default="index",
                flag="--carve-level",
            )
        if level not in levels:
            raise UsageError(f"--carve: carve level {level!r}: use {', '.join(levels)}")
        if pick and level != "chosen":
            raise UsageError("--carve-pick goes with --carve-level chosen")
        if level == "chosen" and not pick:
            if not _interactive(args):
                raise UsageError("carve level 'chosen' needs --carve-pick")
            pick = _ask_kinds("Which kinds of file found in unused space should be kept?")
            level = "chosen" if pick else "index"
        return runner.CarveRequest(level=level, pick=pick, ids=ids, force=args.force)
    if args.carve_level not in {None, "chosen"}:
        raise UsageError(
            "this run already has a carve index: name what to keep with --carve-pick "
            "(kinds) or --carve-id (entries), without --carve-level"
        )
    if not ids and not pick:
        if not _interactive(args):
            raise UsageError("--carve on a run with a carve index needs --carve-pick or --carve-id")
        pick = _ask_kinds(
            "This run lists what carving found and kept none or some of it. Which kinds of "
            "file should be kept now? Each is written out from its recorded place on the "
            "drive and checked against its recorded SHA-256."
        )
        if not pick:
            raise runner.RunAborted("Nothing was chosen, so nothing was carved.")
    return runner.CarveRequest(level="chosen", pick=pick, ids=ids, force=args.force)


def do_carve(args: argparse.Namespace) -> int:
    run = runner.Run.reopen(
        Path(args.carve), list(sys.argv), notify=_notify, confirm=_confirm_factory(args)
    )
    state = run.carve_state()
    if state == "all":
        raise runner.RunAborted(
            f"Run {run.run_id} was already carved and kept everything found. Nothing to add."
        )
    req = carve_request(args, state)
    if args.sandbox:
        run.cfg.sandbox = args.sandbox
    if os.geteuid() != 0 and Path(run.cfg.target).is_block_device():
        raise runner.RunAborted("Reading a drive needs root. Run: sudo forensic-analyze ...")
    outcome = _guarded(lambda: run.carve_more(req))
    say(outcome.message)
    return outcome.exit_code


def _more_request(args: argparse.Namespace, videos: bool) -> tuple[Path, int | None, str] | None:
    """The run, count and folder of an on-request follow-up, from the flags or the menu."""
    name = "video" if videos else "describe"
    given = getattr(args, f"{name}_more")
    if given:
        count, folder = getattr(args, f"{name}_count"), getattr(args, f"{name}_folder") or ""
        if count is not None and count < 1:
            what = "videos" if videos else "pictures"
            raise UsageError(f"--{name}-count needs a number of {what}, 1 or more")
        return Path(given), count, folder
    if videos:
        from forensic_analyze import videomore  # noqa: PLC0415 - only for the menu entry

        return videomore.choose(_output_guess(args))
    from forensic_analyze import describemore  # noqa: PLC0415 - only for the menu entry

    return describemore.choose(_output_guess(args))


def do_describe_more(args: argparse.Namespace, *, videos: bool = False) -> int:
    """Task 4M.7: describe cleared pictures a finished run left for later; with no run folder
    (the menu entry), the run and how many pictures are asked. ``videos`` (task 4N.11): screen
    the videos a run only sampled over their whole length instead."""
    picked = _more_request(args, videos)
    if picked is None:
        say("Nothing was screened." if videos else "Nothing was described.")
        return 0
    run_dir, count, folder = picked
    run = runner.Run.reopen(
        run_dir.resolve(), list(sys.argv), notify=_notify, confirm=_confirm_factory(args)
    )
    if args.sandbox:
        run.cfg.sandbox = args.sandbox
    if os.geteuid() != 0 and Path(run.cfg.target).is_block_device():
        raise runner.RunAborted("Reading a drive needs root. Run: sudo forensic-analyze ...")
    req = runner.DescribeRequest(
        count=count, folder=folder, force=args.force, what="videos" if videos else "pictures"
    )
    outcome = _guarded(lambda: run.describe_more(req))
    say(outcome.message)
    _open_results(outcome)
    return outcome.exit_code


OPEN_DRY_ENV = "AIRLOCK_OPEN_DRY_VIEW"  # tests: print the viewer's unit instead of starting it


def _confirm_flagged_view(args: argparse.Namespace, run_dir: Path) -> None:
    """The warning, then the finding ID typed back (or --confirm-view), before anything runs."""
    from forensic_analyze import opener  # noqa: PLC0415

    try:
        info = opener.locate(run_dir, args.finding)
    except opener.OpenRefused as exc:
        raise runner.RunAborted(f"Nothing was opened: {exc}.") from exc
    if info.sensitive_flag != 1:
        return  # not flagged: --view-flagged changes nothing
    ui.info("Viewing a flagged file", opener.FLAGGED_WARNING)
    if args.confirm_view:
        typed = args.confirm_view
    elif ui.interactive():
        typed = input(f"Type the finding ID ({args.finding}) to view it, or press Enter to stop: ")
    else:
        raise UsageError("--view-flagged with no terminal needs --confirm-view FINDING_ID")
    if typed.strip() != args.finding:
        sessionlog.log_event(TOOL_NAME, "flagged_view_declined", finding_id=args.finding)
        raise runner.RunAborted("Nothing was opened: the finding ID was not typed back.")


def do_open(args: argparse.Namespace) -> int:  # noqa: PLR0912 - one flow, checks in order
    """--open RUN_DIR --finding ID (task 4H.14): a checked copy, shown in a sandboxed viewer."""
    from forensic_analyze import opener, viewer  # noqa: PLC0415

    if not args.finding:
        raise UsageError("--open needs --finding F-000123 (the finding whose file to show)")
    if os.geteuid() != 0:
        raise runner.RunAborted("Opening a file needs root. Run: sudo forensic-analyze --open ...")
    try:
        user = viewer.desktop_user()
        env = viewer.session_env(user, os.environ)
    except viewer.ViewError as exc:
        raise runner.RunAborted(f"Nothing was opened: {exc}.") from exc
    run = runner.Run.reopen(
        Path(args.open), list(sys.argv), notify=_notify, confirm=_confirm_factory(args)
    )
    if args.sandbox:
        run.cfg.sandbox = args.sandbox
    if args.view_flagged:
        _confirm_flagged_view(args, run.run_dir)
    scratch = opener.make_scratch(user, args.finding)
    dry = bool(os.environ.get(OPEN_DRY_ENV))
    try:
        outcome = run.open_file(
            args.finding,
            scratch,
            who=user.pw_name,
            force=args.force,
            view_flagged=bool(args.view_flagged),
        )
        say(outcome.message)
        if outcome.exit_code != runner.EXIT_OK:
            return outcome.exit_code
        copy = Path(outcome.doc["opened"])
        os.chmod(copy, 0o400)
        os.chown(copy, user.pw_uid, user.pw_gid)
        steps = [opener.unit_argv(prep, scratch, user, env) for prep in opener.prepare_argvs(copy)]
        steps.append(
            opener.unit_argv(
                opener.private_bus(opener.viewer_argv(copy), scratch), scratch, user, env
            )
        )
        for argv in steps:
            if dry:
                say("viewer unit: " + jsonio.dumps(argv).replace("\n", " "))
                continue
            res = proc.run(argv, check=False)
            if res.returncode != 0:
                say(f"The viewer ended with status {res.returncode}: {res.stderr.strip()[-300:]}")
                return runner.EXIT_FATAL
        rec = (outcome.doc.get("followups") or [{}])[-1]
        if rec.get("flagged"):  # task 4H.16: after a flagged file was viewed on purpose
            from airlock_ai import escalate  # noqa: PLC0415

            escalate.offer(
                run.run_dir,
                reason=f"You viewed {rec.get('path')}, which screening flagged "
                f"(finding {args.finding})",
                finding_id=args.finding,
                path=str(rec.get("path") or ""),
                sha256=str((rec.get("copy") or {}).get("sha256") or ""),
            )
        return runner.EXIT_OK
    except opener.OpenRefused as exc:
        say(f"Nothing was opened: {exc}.")
        return runner.EXIT_USAGE
    finally:
        if not dry:
            opener.drop_scratch(scratch)


# -- other actions -----------------------------------------------------------------------------


def do_verify(run_dir: Path) -> int:
    problems = signing.verify(run_dir)
    if problems:
        for p in problems:
            say(f"problem: {p}")
        say(f"Run folder {run_dir} does NOT verify. Do not rely on it until this is explained.")
        return 1
    say(f"Run folder {run_dir} verifies: every hash matches and the signature is valid.")
    pub = run_dir / signing.PUB_NAME
    fp = signing.public_key_sha256(pub)
    kid = signing.known_key(pub)
    if kid:
        say(f"The public key (SHA-256 {fp}) is signing key {kid} held on this AIRLOCK system.")
    else:
        say(
            f"The public key (SHA-256 {fp}) is not a key this system holds (or it cannot be "
            "read without sudo). Compare that fingerprint with the session log of the AIRLOCK "
            "system that made the run, or your case notes: a valid signature only shows the "
            "files match the key stored with them."
        )
    return 0


def _purge_allowed(
    run_dir: Path, out_root: Path, purged: Callable[[str], bool], force: bool
) -> bool:
    """Verify the run before purging: only the folders about to go may differ (unless forced)."""
    try:
        signing.check_before_resign(run_dir, out_root, purged, force=force, tool=TOOL_NAME)
    except signing.ResignRefused as exc:
        sessionlog.log_event(TOOL_NAME, "purge_refused", run_dir=str(run_dir), reason=str(exc))
        say(f"Nothing was purged: {exc}.")
        say(
            "Explain the change first (forensic-analyze --verify RUN_DIR), or use --force (logged)."
        )
        return False
    except (signing.SigningError, OSError) as exc:
        sessionlog.log_event(TOOL_NAME, "purge_refused", run_dir=str(run_dir), reason=str(exc))
        say(f"Nothing was purged: the run could not be re-signed afterwards ({exc}).")
        return False
    return True


def do_purge(run_dir: Path, *, force: bool = False) -> int:
    doc_path = run_dir / "run.json"
    if not doc_path.exists():
        say(f"{run_dir} has no run.json. Check the folder name.")
        return 1
    real = run_dir.resolve()
    if len(real.parents) < 3 or real.parents[1].name != "cases":
        say(f"{run_dir} is not a run folder under <output>/cases/. Check the folder name.")
        return 1
    out_root = real.parents[2]
    folders = [d.relative_to(run_dir).as_posix() for d in cleanup.export_dirs(run_dir)]

    def purged(rel: str) -> bool:
        return any(rel.startswith(f"{f}/") for f in folders)

    if not _purge_allowed(run_dir, out_root, purged, force):
        return 1
    res = cleanup.purge_exports(run_dir)
    doc = jsonio.load_json(doc_path)
    doc["purge"] = res.to_dict()
    jsonio.dump_json(doc_path, doc)
    sessionlog.log_event(TOOL_NAME, "purged_exports", run_dir=str(run_dir), **res.to_dict())
    say(f"Removed {res.removed_files} exported files ({res.removed_bytes} bytes).")

    def replaced(rel: str) -> bool:
        return rel == "run.json" or purged(rel)

    try:
        sign = signing.resign(
            run_dir, out_root, replaced, force=force, tool=TOOL_NAME, reason="exports purged"
        )
    except (signing.SigningError, OSError) as exc:
        say(f"Outputs were NOT re-signed: {exc}. The earlier signed list is unchanged.")
        return 1
    if sign.error:
        say(f"Outputs were re-hashed but not signed: {sign.error}")
        return 1
    say("Outputs re-hashed and re-signed; the previous list is kept as outputs.sha256.prev-<n>.")
    return 0


def do_list_targets(args: argparse.Namespace) -> int:
    images_dir = Path(args.images_dir) if args.images_dir else None
    for c in target_mod.candidates(images_dir):
        say(f"{c.path}\t{c.label()}")
    return 0


def do_list_modules() -> int:
    for m in all_modules():
        fs = ",".join(sorted(m.fs_types)) if m.fs_types else "any"
        say(f"{m.order:4d}  {m.name:18s} {m.title} (filesystems: {fs})")
    return 0


@contextlib.contextmanager
def _evidence(
    cand: target_mod.Candidate, method: str
) -> Iterator[tuple[sb.EvidenceHandle, fsdetect.ToolFn, Path, sb.Sandbox]]:
    """The target opened read-only for a look before the run: (handle, tool, scratch, sandbox)."""
    with tempfile.TemporaryDirectory(prefix="airlock-plan.") as tmp:
        work = Path(tmp)
        sandbox = sb.Sandbox(method=method or None)
        try:
            handle = sb.open_evidence(
                cand.path, raw=fsdetect.image_type(cand.path) == "raw", sandbox=sandbox
            )
        except sb.SandboxError as exc:
            raise runner.RunAborted(f"{exc}. Nothing was read.") from exc
        sandbox.devices = [handle.path] if handle.method == "ro_loop" else []
        if handle.method == "path":
            sandbox.ro_paths.append(str(Path(handle.path).parent))

        def tool(argv: list[str], **kw: Any) -> Any:
            cp, _rec = sandbox.run(argv, workdir=work, stdout_path=kw.get("stdout_path"))
            return cp

        try:
            yield handle, tool, work, sandbox
        finally:
            handle.close()


def plan_only(cfg: runner.RunConfig, cand: target_mod.Candidate) -> dict[str, Any]:
    """The run plan without a run folder: volumes, modules, and skip reasons."""
    with _evidence(cand, cfg.sandbox) as (handle, tool, work, sandbox):
        volumes = fsdetect.detect(handle.path, tool=tool, workdir=work, size_bytes=cand.size_bytes)
        spaces = (
            carveplan.measure(handle.path, volumes, tool=tool, workdir=work)
            if cfg.carve != "no"
            else []
        )
    from forensic_analyze.api import Target  # noqa: PLC0415

    tgt = Target(
        Path(cand.path),
        "device" if cand.kind == "device" else "image",
        cand.name,
        volumes=tuple(volumes),
    )
    registry = all_modules()
    planned, missing = presets.modules_for(
        cfg.preset, [m.name for m in registry], cfg.modules, carve=cfg.carve != "no"
    )
    rows = []
    for m in registry:
        if m.name not in planned:
            continue
        ok, why = m.applicable(tgt)
        rows.append({"name": m.name, "runs": ok, "reason": why})
    est = presets.estimate(
        planned, cand.size_bytes, image_mode=cfg.mode == "image", hash_before=cfg.hash_before
    )
    carving = presets.carve_estimate(cfg.carve, carveplan.total_bytes(spaces))
    return {
        "target": cand.to_dict(),
        "mode": cfg.mode,
        "preset": cfg.preset,
        "carve": {
            "level": cfg.carve,
            "pick": list(cfg.carve_pick),
            "unallocated": [s.__dict__ for s in spaces],
            "estimate": carving.describe() if cfg.carve != "no" else "",
        },
        "volumes": [v.__dict__ for v in volumes],
        "modules": rows,
        "not_available": missing,
        "estimate": est.describe(),
        "estimate_by_step": _estimate_record(cfg, cand, planned),
        "sandbox": sandbox.describe(),
    }


# -- main --------------------------------------------------------------------------------------


def _notify(text: str) -> None:
    say(text)


def _confirm_factory(args: argparse.Namespace) -> runner.Confirm:
    def confirm(title: str, text: str) -> bool:
        if args.yes:
            return True
        if ui.interactive():
            return ui.ask_yes_no(title, f"{text}\n\nGo ahead anyway?", flag="--yes")
        return False

    return confirm


WIZARD_STEPS = ("case", "target", "mode", "output", "steps", "check", "copies", "videos", "carve")
VIDEO_SCREENING = ("quick", "full")


def pick_video_screening(args: argparse.Namespace, base: dict[str, Any], planned: list[str]) -> str:
    """Task 4N.11: sample each video (the default) or screen every one over its whole length."""
    setting = getattr(args, "video_screening", None) or base.get("video_screening")
    if setting in VIDEO_SCREENING:
        return str(setting)
    if not _interactive(args) or "video" not in planned:
        return VIDEO_SCREENING[0]
    return ui.ask_choice(
        "Videos",
        "Screening a video over its whole length, with a transcript and a description, takes "
        "minutes for each video. Quick looks at about 20 frames spread over each video "
        "instead. A video with a flagged frame is flagged. Any other is reported as sampled, "
        "not as cleared, and is handled as unscreened: no copy is kept, and it is not "
        'transcribed or described. Afterwards the menu entry "AIRLOCK screen videos in full" '
        "does the full work on the videos you choose.",
        [
            ("quick", "Quick: a sample of each video now, the full work on request"),
            ("full", "Full: every video over its whole length in this run (much longer)"),
        ],
        default="quick",
        flag="--video-screening",
    )


COPY_STEPS = ("images", "video", "audio", "documents", "malware")


def pick_memory(
    args: argparse.Namespace, base: dict[str, Any], planned: list[str]
) -> tuple[bool, str]:
    """Task 4I.18: keep copies on the output drive (the default) or work in memory only."""
    memory = args.memory_only if args.memory_only is not None else base.get("memory_only")
    spill = args.memory_spill or base.get("memory_spill")
    if memory is None:
        if not _interactive(args) or not any(m in COPY_STEPS for m in planned):
            memory = False
        else:
            memory = (
                ui.ask_choice(
                    "Copies of files",
                    "Pictures, video, sound and documents are read to screen, hash and describe "
                    "them. By default a copy of each is kept on the output drive (flagged ones "
                    "are deleted at once). Memory only keeps no copy: each file is read into "
                    "memory, analysed, and deleted, and only the records stay.",
                    [
                        ("copies", "Keep copies on the output drive"),
                        ("memory", "Memory only: keep only the records"),
                    ],
                    default="copies",
                    flag="--memory-only",
                )
                == "memory"
            )
    if memory and spill is None:
        if _interactive(args):
            budget = memonly.budget_bytes()
            spill = ui.ask_choice(
                "Files too big for memory",
                f"Files larger than about {memonly.per_file_bytes(budget) // 1024**2:,} MiB do "
                "not fit in memory on this PC. For those:",
                [(k, memonly.SPILL_HELP[k]) for k in memonly.SPILLS],
                default="temp",
                flag="--memory-spill",
            )
        else:
            spill = "temp"
    return bool(memory), str(spill or "temp")


def configure(
    args: argparse.Namespace,
) -> tuple[runner.RunConfig, runner.RunInputs, target_mod.Candidate]:
    base: dict[str, Any] = {}
    if args.config:
        try:
            loaded = jsonio.load_json(args.config)
        except (OSError, ValueError) as exc:
            raise UsageError(f"Cannot read --config {args.config}: {exc}") from exc
        base = loaded.get("config", loaded) if isinstance(loaded, dict) else {}
    session = {} if args.config else carryover.session_answers()
    ack = authority(args, session)
    clk = clock(args, session)
    blk = blocker(args, base, session)
    w = _Wizard(args, base, carryover.last_case(_output_guess(args)) if not args.config else {})
    w.run()
    key = args.bitlocker_key_file or base.get("bitlocker_key_file") or ""
    purge = (
        args.purge_exports if args.purge_exports is not None else bool(base.get("purge_exports"))
    )
    cand, chk = w.state["cand"], w.state["chk"]
    cfg = runner.RunConfig(
        target=cand.path,
        mode=w.state["mode"],
        imager=w.state["imager"],
        output=str(w.state["out"]),
        preset=w.state["preset"],
        modules=w.state["mods"] if w.state["preset"] == "custom" else [],
        bitlocker_key_file=str(Path(key).resolve()) if key else "",
        purge_exports=purge,
        hash_before=w.hash_before,
        drive_check=w.state.get("check") or "full",
        close_case=w.closing,
        images_dir=args.images_dir or base.get("images_dir", ""),
        sandbox=w.sandbox,
        write_blocker=blk.in_use,
        blocker_make=blk.make,
        blocker_model=blk.model,
        blocker_firmware=blk.firmware,
        blocker_report_url=blk.report_url,
        **w.state["fields"],
    )
    cfg.carve, cfg.carve_pick = w.state["carve"], w.state["kinds"]
    cfg.memory_only, cfg.memory_spill = w.state["memory"], w.state["spill"]
    cfg.describe_pictures = _describe_pictures(args, base)
    cfg.video_screening = w.state["videos"]
    deviations: list[str] = []
    if not chk.enough_space:
        text = output.space_message(chk)
        if not _confirm_factory(args)("Output space", text):
            raise runner.RunAborted(text + " Use a larger output drive or pass --yes.")
        deviations.append(f"started with less output space than estimated: {text}")
    inputs = runner.RunInputs(
        authority=ack,
        clock=clk,
        blocker=blk,
        argv=list(sys.argv),
        accept_smart_warning=bool(args.yes),
        deviations=deviations,
        builds_on=list((w.state.get("drive") or {}).get("runs") or []),
    )
    return cfg, inputs, cand


def _describe_pictures(args: argparse.Namespace, base: dict[str, Any]) -> str:
    """Task 4M.7: no question is asked; the flag, a replayed config, or the sample."""
    setting = getattr(args, "describe_pictures", None) or base.get("describe_pictures") or "sample"
    return setting if setting in ("sample", "all") else "sample"


class _Wizard:
    """The questions about the run, in order, with Back (task 4I.12): each step that put a
    question to the analyst can be returned to, and a last screen lists the answers, any of which
    can be changed, before the run starts. Steps answered by flags or a replayed config ask
    nothing and are skipped going back."""

    def __init__(
        self, args: argparse.Namespace, base: dict[str, Any], last: dict[str, str]
    ) -> None:
        self.args, self.base, self.last = args, base, last
        self.state: dict[str, Any] = {}
        self.asked: set[str] = set()
        self.available = [x.name for x in all_modules()]
        self.hash_before = (
            args.hash_before if args.hash_before is not None else bool(base.get("hash_before"))
        )
        self.sandbox = args.sandbox or base.get("sandbox", "")
        self.closing = bool(getattr(args, "close_case", None))  # task 4K.7

    def step(self, name: str) -> None:
        a, b, st = self.args, self.base, self.state
        before = ui.prompts_shown()
        if self.closing and self._closing_step(name):
            pass
        elif name == "case":
            st["fields"] = case_fields(a, b, self.last)
        elif name == "target":
            st["cand"] = pick_target(a, b)
        elif name == "mode":
            st["mode"], st["imager"] = pick_mode(a, b)
        elif name == "output":
            st["out"] = pick_output(a, b)
        elif name == "steps":
            self._case_drive()
            st["preset"], st["mods"] = pick_preset(
                a, b, self.available, st["cand"].size_bytes, caserecord.done_steps(st["drive"])
            )
            try:
                st["planned"], _missing = presets.modules_for(
                    st["preset"], self.available, st["mods"]
                )
            except presets.PresetError as exc:
                raise UsageError(str(exc)) from exc
        elif name == "check":
            st["check"] = pick_drive_check(a, b, st["cand"], st["mode"], st.get("drive"))
        elif name == "copies":
            st["memory"], st["spill"] = pick_memory(a, b, st["planned"])
        elif name == "videos":
            st["videos"] = pick_video_screening(a, b, st["planned"])
        elif name == "carve":
            self._carve()
        if ui.prompts_shown() > before:
            self.asked.add(name)

    def _closing_step(self, name: str) -> bool:
        """Task 4K.7: closing a case asks no steps, check, copies or carving; True when
        ``name`` was answered here."""
        st = self.state
        if name == "steps":
            self._case_drive()
            if not (st["drive"] or {}).get("anchor"):
                raise UsageError(
                    "There is nothing to close: this case has no full hash of this drive to "
                    "compare with. Run an analysis of it first."
                )
            st["preset"], st["mods"], st["planned"] = "custom", [], []
        elif name == "check":
            st["check"] = "full"
        elif name == "copies":
            st["memory"], st["spill"] = False, "temp"
        elif name == "videos":
            st["videos"] = VIDEO_SCREENING[0]
        else:
            return False
        return True

    def _case_drive(self) -> None:
        """Task 4K.2: what the case already holds for this drive (None for a new drive)."""
        st = self.state
        case_id = case_mod.safe_id(st["fields"].get("case_id") or "CASE")
        try:
            st["drive"] = caserecord.for_target(st["out"], case_id, st["cand"].to_dict())
        except OSError:
            st["drive"] = None
        done = caserecord.done_steps(st["drive"])
        if done and not _interactive(self.args):
            say(f"Case {case_id} already has {len(done)} step(s) done on this drive: "
                + ", ".join(sorted(done)) + ". Steps given again run again.")  # fmt: skip

    def _carve(self) -> None:
        a, b, st = self.args, self.base, self.state
        cand = st["cand"]
        try:
            st["chk"] = output.prepare(
                st["out"],
                target_path=cand.path,
                target_kind=cand.kind,
                target_bytes=cand.size_bytes,
                # Memory only: the steps' copies do not go to the output drive.
                modules=[m for m in st["planned"] if not (st["memory"] and m in COPY_STEPS)],
                image_mode=st["mode"] == "image",
                hash_before=self.hash_before,
                counts=estimate.earlier_counts(Path(st["out"]), cand.serial, cand.size_bytes),
            )
        except output.OutputError as exc:
            raise runner.RunAborted(str(exc)) from exc
        if self.closing:
            st["carve"], st["kinds"] = "no", []
            return
        st["carve"] = pick_carve(a, b, cand, st["chk"], sandbox=self.sandbox)
        st["kinds"] = pick_carve_kinds(a, b, st["carve"])
        if st["carve"] == "chosen" and not st["kinds"]:
            say("No kind of file was ticked: carving will list what it finds and keep nothing.")
            st["carve"] = "index"

    def run(self) -> None:
        i = 0
        with ui.back_allowed():
            while i < len(WIZARD_STEPS):
                try:
                    self.step(WIZARD_STEPS[i])
                    i += 1
                except ui.Back:
                    earlier = [j for j in range(i) if WIZARD_STEPS[j] in self.asked]
                    i = earlier[-1] if earlier else i
            if not self.args.dry_run:
                pictures = _describe_pictures(self.args, self.base)
                show_estimate(self.state["out"], self.state["cand"], self.state["planned"],
                              self.state["mode"], self.hash_before,
                              describe_pictures=pictures,
                              video_screening=self.state["videos"])  # fmt: skip
            while self.asked and _interactive(self.args) and not self.args.dry_run:
                pick = self._review()
                if pick == "start":
                    break
                if pick == "stop":
                    raise runner.RunAborted("Stopped before the run started; nothing was written.")
                self._change(pick)

    def _change(self, name: str) -> None:
        """Ask one step again; the steps that depend on it follow."""
        follow = {
            "target": ("steps", "check", "copies", "videos", "carve"),
            "mode": ("check", "carve"),
            "output": ("carve",),
            "steps": ("copies", "videos", "carve"),
            "copies": ("carve",),
        }
        for step in (name, *follow.get(name, ())):
            while True:
                try:
                    self.step(step)
                    break
                except ui.Back:
                    break

    def _review(self) -> str:
        st = self.state
        f = st["fields"]
        carve = st["carve"] + (f" ({', '.join(st['kinds'])})" if st["kinds"] else "")
        steps = (
            "none: close the case (hash the drive in full and compare it with the anchor)"
            if self.closing
            else st["preset"].capitalize() + f": {len(st['planned'])} steps"
        )
        if st.get("drive"):
            steps += f", adding to {len(st['drive']['runs'])} earlier run(s) of this drive"
        lines = {
            "case": f"Case {f.get('case_id') or '-'}, exhibit {f.get('exhibit_id') or '-'}, "
            f"examiner {f.get('examiner') or '-'}",
            "target": f"Drive or image: {st['cand'].name}, {' '.join(st['cand'].label().split())}",
            "mode": "Read directly (no copy)" if st["mode"] == "direct" else "Copy first",
            "output": f"Results to: {st['out']}",
            "steps": f"Steps: {steps}",
            "copies": "Copies: memory only, records kept"
            + (f" (files too big for memory: {st['spill']})" if st["memory"] else "")
            if st["memory"]
            else "Copies: kept on the output drive",
            "videos": "Videos: every one screened over its whole length in this run"
            if st.get("videos") == "full"
            else "Videos: a sample of each now (not a clearance), the full work on request",
            "carve": f"Carving: {carve}",
            "check": "Drive check: "
            + (
                "same drive as the case's anchor run, not hashed again"
                if st.get("check") == "anchor"
                else "hashed in full"
            ),
        }
        choices = [("start", "Start the analysis with these answers")]
        choices += [(k, f"Change: {lines[k]}") for k in WIZARD_STEPS if k in self.asked]
        choices.append(("stop", "Stop without starting"))
        return ui.ask_choice(
            "Ready to start",
            "These are your answers. Start, or pick one to change it:",
            choices,
            default="start",
            flag="--yes",
        )


def _estimate_record(
    cfg: runner.RunConfig, cand: target_mod.Candidate, planned: list[str]
) -> dict[str, Any]:
    counts = estimate.earlier_counts(Path(cfg.output), cand.serial, cand.size_bytes)
    device = estimate.session_device()
    passes = 4 if cfg.mode == "image" else 2 if cfg.hash_before else 1
    lines = estimate.plan(
        planned,
        cand.size_bytes,
        counts,
        device,
        hash_passes=passes,
        sample=estimate.describe_sample(cfg.describe_pictures),
        video_quick=cfg.video_screening != "full",
    )
    return estimate.as_record(lines, counts, device)


def show_estimate(
    out_root: Path,
    cand: target_mod.Candidate,
    planned: list[str],
    mode_name: str,
    hash_before: bool,
    *,
    describe_pictures: str = "sample",
    video_screening: str = "quick",
) -> None:
    """Task 4I.11: time and space per step and in total, before the run starts."""
    counts = estimate.earlier_counts(out_root, cand.serial, cand.size_bytes)
    passes = 4 if mode_name == "image" else 2 if hash_before else 1
    lines = estimate.plan(
        planned,
        cand.size_bytes,
        counts,
        estimate.session_device(),
        hash_passes=passes,
        sample=estimate.describe_sample(describe_pictures),
        video_quick=video_screening != "full",
    )
    titles = {m.name: m.title for m in all_modules()}
    say("Time and space for this run:\n" + estimate.render(lines, titles, counts))


def _other_action(args: argparse.Namespace) -> int | None:  # noqa: PLR0911 - one per action
    """--verify, --purge-run, --carve and the two lists; None when none was asked for."""
    if args.verify:
        return do_verify(Path(args.verify))
    if args.purge_run:
        return do_purge(Path(args.purge_run), force=args.force)
    if args.skip_step:
        return do_skip_step(Path(args.skip_step))
    if args.clock_correction is not None:
        return do_clock_correction(args)
    if args.carve:
        return do_carve(args)
    if args.describe_more is not None:
        return do_describe_more(args)
    if args.video_more is not None:
        return do_describe_more(args, videos=True)
    if args.open:
        return do_open(args)
    if args.list_targets:
        return do_list_targets(args)
    if args.list_modules:
        return do_list_modules()
    return None


def _resume(args: argparse.Namespace) -> int:
    inputs = runner.RunInputs(
        authority=case_mod.AuthorityAck(True, timeutil.iso(), "resume"),
        clock=case_mod.clock_record(),
        blocker=target_mod.BlockerRecord(),
        argv=list(sys.argv),
        accept_smart_warning=bool(args.yes),
    )
    run = runner.Run.resume(
        Path(args.resume).resolve(), inputs, notify=_notify, confirm=_confirm_factory(args)
    )
    if args.sandbox:
        run.cfg.sandbox = args.sandbox
    _listen_for_skip(run)
    run.on_results_ready = lambda home: _open_page(home, run.run_dir)
    outcome = _guarded(run.execute)
    say(outcome.message)
    _open_results(outcome)
    _offer_review(run.run_dir)
    return outcome.exit_code


def _open_results(outcome: runner.Outcome) -> None:
    """Task 4J.4: when a run ends, its results page opens by itself on the desktop."""
    home = str((outcome.doc or {}).get("home_page") or "")
    if home:
        _open_page(Path(home), outcome.run_dir)


def _open_page(home: Path, run_dir: Path) -> None:
    """Open a results page in the viewer, on a desktop, without waiting (tasks 4J.4, 4J.6)."""
    from airlock_ai import askdb_window  # noqa: PLC0415 - only for a run's results
    from forensic_analyze import viewer  # noqa: PLC0415

    if os.environ.get(askdb_window.NO_WINDOW_ENV) or not ui.interactive():
        return
    try:
        viewer.open_detached(home, also_ro=[run_dir])
    except viewer.ViewError as exc:
        say(f'Results page: not opened ({exc}). Open it with "AIRLOCK results" in the dock.')
        return
    say('Results page: opened in a window with no network. "AIRLOCK results" in the dock opens '
        "it again.")  # fmt: skip


def _offer_review(run_dir: Path) -> None:
    """When a run ends: offer escalation for case-list matches (4H.16); then, unless it was
    escalated, open the "ask the database" window on a desktop (4H.13)."""
    from airlock_ai import askdb_window, escalate  # noqa: PLC0415 - only for a finished run

    hits = [] if escalate.is_escalated(run_dir) else escalate.case_hits(run_dir)
    if hits:
        first = hits[0]
        if escalate.offer(
            run_dir,
            reason=f"{first['path']} is on the case hash list {first['list']!r} "
            f"(finding {first['finding_id']})",
            finding_id=first["finding_id"],
            path=first["path"],
            sha256=first["sha256"],
            others=len(hits) - 1,
        ):
            return
    if escalate.is_escalated(run_dir):
        return
    askdb_window.offer_after_run(run_dir, interactive=ui.interactive(), say=say)


def _output_guess(args: argparse.Namespace) -> Path:
    return Path(args.output).resolve() if args.output else output.default_root()


def _offer_resume(args: argparse.Namespace) -> Path | None:
    """Before setting up a new run, offer to continue the newest unfinished one."""
    if args.config or args.target or args.dry_run or not _interactive(args):
        return None
    runs = carryover.unfinished(_output_guess(args))
    if not runs:
        return None
    run_dir, doc = runs[0]
    if ui.ask_yes_no(
        "Unfinished run",
        f"An unfinished run was found: {carryover.describe_run(run_dir, doc)}. Continue it?",
        default=True,
        flag="--resume",
    ):
        return run_dir
    return None


def do_clock_correction(args: argparse.Namespace) -> int:
    """Task 4J.8: a signed record that the PC's clock was off during a finished run; with no
    run folder (the menu entry, task 4K.8), the clock is measured and the runs are asked."""
    if not args.clock_correction:
        return _clock_correction_menu(args)
    amount = args.clock_offset
    if amount is None:
        amount = ui.ask_text(
            "Clock correction",
            "How far was the PC's clock off? +5h when it was 5 hours behind the true time, "
            "-30m when 30 minutes ahead:",
            flag="--clock-offset",
        )
    try:
        offset = case_mod.parse_offset(amount)
    except case_mod.CaseError as exc:
        raise UsageError(str(exc)) from exc
    reason = args.clock_reason
    if reason is None:
        reason = ui.ask_text(
            "Clock correction",
            "How was the difference found (for example: the PC's clock compared with a phone)?",
            flag="--clock-reason",
        )
    run = runner.Run.reopen(
        Path(args.clock_correction).resolve(), list(sys.argv), notify=_notify,
        confirm=_confirm_factory(args),
    )  # fmt: skip
    who = os.environ.get("SUDO_USER") or os.environ.get("USER") or "not recorded"
    outcome = run.clock_correction(offset, reason, who=who, force=args.force)
    say(outcome.message)
    _open_results(outcome)
    return outcome.exit_code


def _clock_correction_menu(args: argparse.Namespace) -> int:
    from forensic_analyze import clockfix  # noqa: PLC0415 - only for the menu entry

    picked = clockfix.choose(_output_guess(args))
    if picked is None:
        say("No clock correction was recorded.")
        return 0
    dirs, offset, reason = picked
    who = os.environ.get("SUDO_USER") or os.environ.get("USER") or "not recorded"
    worst = 0
    for run_dir in dirs:
        try:
            run = runner.Run.reopen(
                run_dir.resolve(), list(sys.argv), notify=_notify, confirm=_confirm_factory(args)
            )
            outcome = run.clock_correction(offset, reason, who=who, force=args.force)
        except runner.RunAborted as exc:
            say(f"{run_dir.name}: {exc}")
            worst = max(worst, runner.EXIT_FATAL)
            continue
        say(f"{run_dir.name}: {outcome.message}")
        worst = max(worst, outcome.exit_code)
    return worst


def do_skip_step(run_dir: Path) -> int:
    """Task 4I.16: ask a running run to skip its current step."""
    if not (run_dir / "run.json").is_file() or not (run_dir / "forensic-analyze.pid").is_file():
        say(f"{run_dir} is not a run that is going on now; nothing to skip.")
        return 2
    skipstep.request(run_dir)
    say(
        "Asked the run to skip the step it is on. It stops at its next pause; what it found "
        "is kept and the next step starts."
    )
    return 0


def _guarded(work: Callable[[], runner.Outcome]) -> runner.Outcome:
    """Task 4J.3: a long run asks before a Ctrl+C stops it."""
    say(ctrlc.COPY_HINT)
    with ctrlc.Guard(say).installed():
        return work()


def _listen_for_skip(run: runner.Run) -> None:
    if skipstep.listen(run.run_dir, say) is not None:
        run.skip_hint = True


def _new_run(args: argparse.Namespace) -> int:
    earlier = _offer_resume(args)
    if earlier is not None:
        args.resume = str(earlier)
        return _resume(args)
    cfg, inputs, cand = configure(args)
    if args.dry_run:
        say(jsonio.dumps(plan_only(cfg, cand)))
        return 0
    confirm_target(args, cand)
    if os.geteuid() != 0 and cand.kind == "device":
        raise runner.RunAborted("Reading a drive needs root. Run: sudo forensic-analyze ...")
    run = runner.Run.start(cfg, inputs, notify=_notify, confirm=_confirm_factory(args))
    say(f"Run {run.run_id}: results go to {run.run_dir}")
    _listen_for_skip(run)
    run.on_results_ready = lambda home: _open_page(home, run.run_dir)
    outcome = _guarded(run.execute)
    say(outcome.message)
    _open_results(outcome)
    _offer_review(run.run_dir)
    return outcome.exit_code


def main(argv: Sequence[str] | None = None) -> int:
    # Every time is UTC (control 1.5); tools run outside the sandbox inherit this too.
    os.environ["TZ"] = "UTC"
    time.tzset()
    args = build_parser().parse_args(argv)
    code: int
    try:
        other = _other_action(args)
        if other is not None:
            code = other
        elif args.resume:
            code = _resume(args)
        else:
            code = _new_run(args)
    except (UsageError, ui.NonInteractiveError, presets.PresetError, case_mod.CaseError) as exc:
        say(f"forensic-analyze: {exc}")
        code = runner.EXIT_USAGE
    except runner.RunAborted as exc:
        say(f"forensic-analyze: {exc}")
        sessionlog.log_event(TOOL_NAME, "run_stopped", reason=str(exc))
        code = runner.EXIT_FATAL
    except KeyboardInterrupt:
        say("forensic-analyze: stopped by the operator. Continue later with --resume RUN_DIR.")
        code = 130
    return code


if __name__ == "__main__":
    raise SystemExit(main())
