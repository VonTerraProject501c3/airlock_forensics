"""forensic-session-start: open a new session log and record the state of this PC.

Tasks 4.10, 4.11, 4.15 (clock), 4F.6 (image age), 2B.14 (ASSETS hash check), 4C.22 (hardware
write blocker advisory), and surviving risk 14 (authority acknowledgement on the first screen).

Order: the questions come first (authority, clock, hardware write blocker) so the operator can walk
away while the long checks run (tool versions, disks, radios, network, image age, ASSETS).
Every question has a flag; ``--yes`` takes the default for every question except authority,
which always needs ``--authority-ack`` or a typed answer.

The system clock is never changed. The operator's reference time and the difference are logged.

Task 4I.7: each step is announced as it starts, in plain words (``STEPS``): what it does, why,
and roughly how long, numbered "Step n of 7", so a slow check is never mistaken for a hang.

Task 4I.8: at the end of an interactive session start, the Start-here guide opens in the viewer
(``forensic-view --guide``, no network) and the terminal asks "Start the guided analysis now?"
(default yes); yes replaces this process with ``forensic-analyze``. ``--no-guide`` skips both.
"""

from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import os
import re
import shutil
import subprocess
import sys
from typing import Any

from airlock_common import hashing, sessionlog, timeutil, ui
from airlock_session import clockcheck, system
from airlock_session.common import CommandError, load_config, log, run_main

TOOL = "forensic-session-start"

# Task 4I.7: (key, title, what it does and why, roughly how long), in the order they run.
STEPS: tuple[tuple[str, str, str, str], ...] = (
    (
        "log",
        "Opening a new session log",
        "It records everything done on this PC until the next session start, so the work can be "
        "checked later",
        "a moment",
    ),
    (
        "authority",
        "Your authority to examine",
        "You confirm you have the owner's permission or the legal authority to examine the "
        "drives you will use; AIRLOCK stops if you do not",
        "your answer",
    ),
    (
        "clock",
        "Checking the clock",
        "AIRLOCK has no network, so nothing sets the clock. You compare it with a trusted clock; "
        "AIRLOCK records any difference and never changes the clock",
        "your answer",
    ),
    (
        "blocker",
        "The hardware write blocker",
        "You say whether evidence drives go through one. The answer is recorded and reused by "
        "the guided analysis until the PC restarts",
        "your answer",
    ),
    (
        "record",
        "Recording this PC",
        "The system and tool versions, every drive attached and whether it is read-only, radios "
        "and network devices: the state the work starts from. You can leave it now",
        "a few seconds",
    ),
    (
        "assets",
        "Checking that AIRLOCK's own files are intact",
        "Every tool, hash list and AI model on the ASSETS partition is read and compared with the "
        "signed list made when this drive was set up; a damaged or changed file could give wrong "
        "results",
        "a few minutes, longer when many models are staged",
    ),
    (
        "ai",
        "Testing the local AI",
        "The model is loaded once to check that it runs on the graphics card chosen for it and "
        "answers a simple question correctly",
        "up to a few minutes",
    ),
)
QUICK_ASSETS = ("Only the sizes of AIRLOCK's files on ASSETS are checked (--quick-asset-check)",
                "seconds")  # fmt: skip


def say_step(key: str, *, what: str = "", how_long: str = "") -> None:
    """Print "Step n of N: title. What it does (how long)." for the step ``key``."""
    keys = [s[0] for s in STEPS]
    n = keys.index(key)
    _key, title, text, time = STEPS[n]
    print(f"\nStep {n + 1} of {len(STEPS)}: {title}. {what or text} ({how_long or time}).")


AUTHORITY_TEXT = (
    "Only examine a drive when you have the owner's permission or the legal authority to do so "
    "(for example a warrant, a court order, or written consent). AIRLOCK records your answer "
    "in the session log."
)
AUTHORITY_SHA256 = hashing.sha256_bytes(AUTHORITY_TEXT.encode("utf-8"))
# Task 4H.15: the same question forensic-analyze asks (forensic_analyze.case).
AUTHORITY_KIND_QUESTION = (
    "Is this examination done by or for law enforcement, under a warrant, a court order or a "
    "similar legal authority? Only then can a file that screening flagged be viewed on purpose, "
    "and every such view is recorded. Answer no for any other examination."
)

ADVISORY_TEXT = (
    "Connect each evidence drive through a hardware write blocker, ideally one with a "
    "published NIST CFTT or DHS test report.\n\n"
    "AIRLOCK also sets a software read-only flag on every attached drive. That flag is a "
    "second layer of protection. It is not a substitute for a hardware write blocker: root can "
    "clear it, and some drive commands go around it."
)
ADVISORY_SHA256 = hashing.sha256_bytes(ADVISORY_TEXT.encode("utf-8"))

BLOCKER_ANSWERS = ("yes", "no", "unknown")
CLOCK_WARN_SECONDS = 60.0

_TZ_SUFFIX = re.compile(r"(Z|z|[+-]\d{2}:?\d{2})$")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog=TOOL,
        description=(
            "Start a new AIRLOCK session: record the time, the hardware clock, the kernel, tool "
            "versions, attached drives and their read-only flags, radios, network, image age, "
            "and the ASSETS check in a new session log. Changes nothing on the system."
        ),
    )
    p.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="do not ask; use the default for every question (authority still needs "
        "--authority-ack)",
    )
    p.add_argument(
        "--authority-ack",
        action="store_true",
        help="confirm you have the owner's permission or legal authority to examine drives",
    )
    p.add_argument(
        "--authority-kind",
        choices=("law-enforcement", "other"),
        help="who examines in this session: law enforcement (warrant, court order) or other "
        "(default other); self-declared and recorded. Only law enforcement may view a flagged "
        "file on purpose",
    )
    clock = p.add_mutually_exclusive_group()
    clock.add_argument(
        "--clock-ok",
        action="store_true",
        help="you checked the system time against a trusted clock and it is right",
    )
    clock.add_argument(
        "--reference-time",
        metavar="ISO",
        help="the correct time now in UTC from a trusted clock, e.g. 2026-11-15T09:30:00Z",
    )
    p.add_argument(
        "--time-zone",
        metavar="NAME",
        help="your time zone, for the clock check (e.g. America/New_York); remembered on the drive",
    )
    p.add_argument(
        "--reference-source",
        metavar="TEXT",
        default="",
        help="where the reference time came from (phone, radio clock, time signal)",
    )
    p.add_argument(
        "--write-blocker",
        choices=BLOCKER_ANSWERS,
        help="is the evidence drive connected through a hardware write blocker?",
    )
    p.add_argument(
        "--blocker-model", metavar="TEXT", help="make and model of the hardware write blocker"
    )
    p.add_argument(
        "--quick-asset-check",
        action="store_true",
        help="check ASSETS files by size only instead of hashing every file",
    )
    p.add_argument(
        "--no-ai-check",
        action="store_true",
        help="skip the local AI self-test (it loads the model once to see where it runs)",
    )
    p.add_argument(
        "--ai-fallback",
        choices=("cpu", "integrated", "off"),
        help="if the AI cannot run on the graphics card chosen for it: use the processor (cpu, "
        "the default), the built-in graphics (integrated), or no AI (off); holds until reboot",
    )
    p.add_argument(
        "--no-guide",
        action="store_true",
        help="do not open the Start-here guide or offer to start the guided analysis at the end",
    )
    p.add_argument(
        "--pause-at-end",
        action="store_true",
        help="wait for Enter before exiting (used by the login launcher)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    code = run_main(TOOL, lambda: run(args))
    if args.pause_at_end and sys.stdin.isatty():
        with contextlib.suppress(EOFError):
            input("\nPress Enter to close this window. ")
    return code


# ------------------------------------------------------------------ questions


def _show(title: str, text: str, dialog: bool) -> None:
    """A dialog when a question follows on a terminal; plain text otherwise (kept in logs)."""
    if dialog:
        ui.info(title, text)
    else:
        print(f"== {title} ==\n{text}\n")


def authority(args: argparse.Namespace, ask: bool) -> dict[str, Any]:
    """First screen (surviving risk 14). Stops the session start unless acknowledged."""
    _show("Authority to examine", AUTHORITY_TEXT, ask and not args.authority_ack)
    if args.authority_ack:
        via = "flag"
    elif ask:
        if not ui.ask_yes_no(
            "Authority to examine",
            "Do you have the owner's permission or legal authority to examine the drives "
            "you will use in this session?",
            flag="--authority-ack",
        ):
            log(TOOL, "authority_declined", text_sha256=AUTHORITY_SHA256)
            raise CommandError(
                "stopped: permission or legal authority was not confirmed. "
                "Run forensic-session-start again once you have it."
            )
        via = "prompt"
    else:
        log(TOOL, "authority_missing", text_sha256=AUTHORITY_SHA256)
        raise CommandError(
            "the authority question was not answered. Pass --authority-ack once you have the "
            "owner's permission or legal authority."
        )
    kind = (args.authority_kind or "").replace("-", "_")
    if not kind and via == "prompt":  # asked with the acknowledgement; flags ask nothing
        kind = (
            "law_enforcement"
            if ui.ask_yes_no(
                "Who examines",
                AUTHORITY_KIND_QUESTION,
                default=False,
                flag="--authority-kind law-enforcement",
            )
            else "other"
        )
    return log(
        TOOL,
        "authority_ack",
        acknowledged=True,
        via=via,
        text=AUTHORITY_TEXT,
        text_sha256=AUTHORITY_SHA256,
        kind=kind or "other",
    )


def parse_reference(value: str) -> dt.datetime:
    """An operator-entered UTC time. It must carry ``Z`` or an explicit offset."""
    text = value.strip()
    if not text:
        raise ValueError("the reference time is empty")
    if not _TZ_SUFFIX.search(text):
        raise ValueError(
            "the reference time has no time zone. Write it in UTC with a Z at the end, "
            "for example 2026-11-15T09:30:00Z"
        )
    try:
        return timeutil.parse_iso(text.replace(" ", "T", 1))
    except ValueError as exc:
        raise ValueError(
            f"{text!r} is not a date and time. Use the form 2026-11-15T09:30:00Z"
        ) from exc


def clock_check(args: argparse.Namespace, ask: bool) -> tuple[dict[str, Any], list[str]]:
    """Task 4.15: show the clocks, ask for confirmation or a reference time, log the offset."""
    hw = system.hardware_clock()
    system_utc = timeutil.iso()
    hw_minus_sys = system.seconds_between(hw["utc"], system_utc)
    flagged = bool(args.reference_time or args.clock_ok)
    tz_name = _time_zone(args, ask and not flagged)
    local = (
        f"The PC's time in {tz_name}: {clockcheck.local_text(timeutil.utcnow(), tz_name)}\n"
        if tz_name
        else ""
    )
    shown = (
        f"{local}System time (UTC):   {timeutil.iso(micro=False)}\n"
        f"Hardware clock (UTC): {hw['utc'] or 'could not be read'}\n\n"
        "There is no network, so nothing sets the clock. Check the time against a trusted "
        "clock (a phone on network time, a radio clock). AIRLOCK never changes the clock; it "
        "records the difference so times in the logs can be corrected."
    )
    _show("Clock check", shown, ask and not flagged)
    fields: dict[str, Any] = {
        "system_utc": system_utc,
        "hardware_clock": hw,
        "hardware_minus_system_seconds": hw_minus_sys,
        "system_time_changed": False,
        "reference_time": "",
        "reference_source": args.reference_source,
        "offset_seconds": None,
        "offset_meaning": "reference minus system time; corrected time = system time + offset",
        "time_zone": tz_name,
    }
    if args.reference_time:
        try:
            ref = parse_reference(args.reference_time)
        except ValueError as exc:
            raise CommandError(f"--reference-time: {exc}") from exc
        fields.update(status="reference_entered", via="flag")
        _apply_reference(fields, ref)
        fields["reference_source"] = fields["reference_source"] or "operator"
    elif args.clock_ok:
        fields.update(status="confirmed", via="flag", offset_seconds=0.0)
    elif ask:
        # Task 4J.8: the analyst types the time a trusted clock shows, in their own zone; Enter
        # alone is never an answer.
        ref = _ask_local_reference(tz_name)
        _apply_reference(fields, ref)
        fields["typed_in_zone"] = tz_name
        if abs(fields["offset_seconds"]) <= clockcheck.CONFIRM_SECONDS:
            diff = fields["offset_seconds"]
            fields.update(status="confirmed", via="prompt", difference_seconds=diff,
                          offset_seconds=0.0)  # fmt: skip
        else:
            fields.update(status="reference_entered", via="prompt")
        if not fields["reference_source"]:
            fields["reference_source"] = ui.ask_text(
                "Clock check",
                "Where did you read that time (phone, radio clock, time signal)?",
                "operator's trusted clock",
                flag="--reference-source",
            )
    else:
        fields.update(status="not_checked", via="default")
    warnings = _clock_warnings(fields)
    log(TOOL, "clock_check", **fields)
    return fields, warnings


def _asset_check(deep: bool) -> tuple[str, dict[str, Any]]:
    """The check of AIRLOCK's own files; the deep one shows its progress (task 4J.12: it read
    every staged file for 8.5 minutes with no sign on 2026-12-01)."""
    if not deep:
        return system.asset_check(deep=False)
    from forensic_analyze import progress as progress_mod  # noqa: PLC0415

    tracker = progress_mod.Tracker(
        "Checking AIRLOCK's own files", lambda s: print(s, flush=True), None
    )
    with tracker:
        return system.asset_check(
            deep=True, progress=lambda done, total: tracker.update(done, total, "bytes")
        )


def _time_zone(args: argparse.Namespace, ask: bool) -> str:
    """The analyst's time zone: the flag, else the one remembered on this drive (confirmed),
    else asked; remembered for next time. "" when not asked and none is known."""
    if args.time_zone:
        try:
            clockcheck.zone(args.time_zone)
        except ValueError as exc:
            raise CommandError(f"--time-zone: {exc}") from exc
        clockcheck.remember_zone(args.time_zone.strip())
        return args.time_zone.strip()
    known = clockcheck.remembered_zone()
    if not ask:
        return known
    if known and ui.ask_yes_no(
        "Clock check", f"Your time zone is {known} (remembered on this drive). Still right?",
        default=True, flag="--time-zone",
    ):  # fmt: skip
        return known
    choice = ui.ask_choice(
        "Clock check", "Which time zone are you in? The PC's time is shown in it.",
        list(clockcheck.ZONES), default=known or "America/New_York", flag="--time-zone",
    )  # fmt: skip
    while True:
        name = choice
        if choice == "other":
            name = ui.ask_text("Clock check", "Time zone name (for example Australia/Sydney):",
                               flag="--time-zone")  # fmt: skip
        try:
            clockcheck.zone(name)
        except ValueError as exc:
            print(str(exc))
            choice = "other"
            continue
        clockcheck.remember_zone(name)
        return name


def _ask_local_reference(tz_name: str) -> dt.datetime:
    where = tz_name or "UTC"
    for _ in range(3):
        answer = ui.ask_text(
            "Clock check",
            f"What time does your phone or another trusted clock show now, in {where}? Type it "
            "as HH:MM, for example 14:05 or 2:05 pm:",
            flag="--reference-time",
        )
        try:
            if _TZ_SUFFIX.search(answer.strip()) and "T" in answer.upper():
                return parse_reference(answer)  # a full UTC time still works
            return clockcheck.parse_local(answer, where, timeutil.utcnow())
        except ValueError as exc:
            print(str(exc))
    raise CommandError(
        "no usable time after three tries. Run again with --reference-time "
        "2026-11-15T09:30:00Z (your trusted clock's UTC time)."
    )


def _ask_reference() -> dt.datetime:
    for _ in range(3):
        answer = ui.ask_text(
            "Clock check",
            "Enter the correct time now, in UTC, like 2026-11-15T09:30:00Z:",
            flag="--reference-time",
        )
        try:
            return parse_reference(answer)
        except ValueError as exc:
            print(str(exc))
    raise CommandError(
        "no usable reference time after three tries. Run again with --reference-time "
        "2026-11-15T09:30:00Z (your trusted clock's UTC time)."
    )


def _apply_reference(fields: dict[str, Any], ref: dt.datetime) -> None:
    entered_at = timeutil.utcnow()
    fields["reference_time"] = timeutil.iso(ref)
    fields["system_utc_at_entry"] = timeutil.iso(entered_at)
    fields["offset_seconds"] = round((ref - entered_at).total_seconds(), 3)


def _clock_warnings(fields: dict[str, Any]) -> list[str]:
    out: list[str] = []
    off = fields.get("offset_seconds")
    if fields["status"] == "not_checked":
        out.append(
            "The clock was not checked. Times in this session are the PC's own time. "
            "Run forensic-session-start again with --reference-time to record the difference."
        )
    elif off is not None and abs(off) > CLOCK_WARN_SECONDS:
        hours = clockcheck.whole_hours(off)
        if hours is not None:
            fields["local_time_suspected"] = True
            out.append(
                f"The PC's clock is {clockcheck.offset_words(off)}: a difference of whole hours "
                "means the PC keeps its clock in local time (Windows does). AIRLOCK does not "
                f"change the clock; it records the difference ({off:+.0f} seconds) and every run "
                "and report shows it, so times can be corrected."
            )
        else:
            out.append(
                f"The system clock is {clockcheck.offset_words(off)} ({off:+.0f} seconds). Add "
                "this to times in the logs to correct them."
            )
    hw = fields.get("hardware_minus_system_seconds")
    if system.looks_like_local_time(hw):
        out.append(
            "The hardware clock differs from the system time by whole quarter hours. The PC may "
            "keep its clock in local time (Windows does). Times in this session are UTC as set "
            "at boot; check them against your trusted clock."
        )
    return out


def write_blocker(args: argparse.Namespace, ask: bool) -> tuple[dict[str, Any], list[str]]:
    """Task 4C.22, session half: advise a hardware write blocker and log the answer."""
    answer = args.write_blocker
    _show("Hardware write blocker", ADVISORY_TEXT, ask and answer is None)
    via = "flag"
    if answer is None:
        if ask:
            answer = ui.ask_choice(
                "Hardware write blocker",
                "Are evidence drives connected through a hardware write blocker?",
                [
                    ("yes", "a hardware write blocker is in use"),
                    ("no", "drives are connected directly"),
                    ("unknown", "not sure, or no evidence drive yet"),
                ],
                default="unknown",
                flag="--write-blocker",
            )
            via = "prompt"
        else:
            answer, via = "unknown", "default"
    model = (args.blocker_model or "").strip()
    if answer == "yes" and not model and ask:
        model = ui.ask_text(
            "Hardware write blocker",
            "Make and model of the hardware write blocker (leave empty to skip):",
            flag="--blocker-model",
        ).strip()
    fields = {
        "answer": answer,
        "model": model,
        "via": via,
        "advisory_sha256": ADVISORY_SHA256,
        "software_flag_role": "second layer, not a substitute",
    }
    log(TOOL, "write_blocker", **fields)
    warnings: list[str] = []
    if answer != "yes":
        warnings.append(
            "No hardware write blocker recorded. The software read-only flag is a second layer "
            "only; use a hardware write blocker for evidence drives."
        )
    return fields, warnings


# ------------------------------------------------------------------ the run


def run(args: argparse.Namespace) -> int:
    ask = ui.interactive() and not args.yes
    cfg = load_config()
    max_age = int(cfg.get("image_max_age_days") or 90)
    age = system.image_age(max_age)
    print(
        "AIRLOCK session start. Three questions come first (authority, clock, hardware write "
        "blocker); "
        "then the checks run on their own."
    )
    say_step("log")
    try:
        path = sessionlog.new_session(
            TOOL,
            airlock_version=age.get("version", ""),
            build_date=age.get("build_date", ""),
            git_commit=age.get("git_commit", ""),
        )
    except PermissionError as exc:
        raise CommandError(
            "cannot create the session log. Run it again with sudo: sudo forensic-session-start"
        ) from exc
    print(f"AIRLOCK session log: {path}\n")
    if cfg.get("config_error"):
        log(TOOL, "config_error", reason=cfg["config_error"])

    warnings: list[str] = []
    say_step("authority")
    authority(args, ask)
    say_step("clock")
    _, w = clock_check(args, ask)
    warnings += w
    say_step("blocker")
    _, w = write_blocker(args, ask)
    warnings += w

    say_step("record")
    log(TOOL, "kernel", **system.kernel_info())
    versions = system.tool_versions()
    absent = sorted(k for k, v in versions["commands"].items() if v["status"] == "absent")
    log(TOOL, "tool_versions", absent=absent, **versions)
    log(TOOL, "lsblk", devices=system.lsblk_tree())
    warnings += _record_disks()
    warnings += _record_radios_and_network()
    warnings += _record_image_age(age)

    deep = not args.quick_asset_check
    say_step("assets", **({} if deep else {"what": QUICK_ASSETS[0], "how_long": QUICK_ASSETS[1]}))
    event, data = _asset_check(deep)
    log(TOOL, event, **data)
    warnings += _asset_warnings(event, data)

    ai_line = ""
    if args.ai_fallback:
        _save_fallback(args.ai_fallback, "flag")
    if not args.no_ai_check:
        ai_line, w = _ai_check(args, ask)
        warnings += w
    else:
        say_step("ai", what="Skipped (--no-ai-check)", how_long="none")

    log(TOOL, "session_ready", warnings=warnings, log_path=str(path))
    _summary(path, age, warnings, ai_line)
    if ask and not args.no_guide:
        _start_here()
    return 0


def _open_guide(argv: list[str]) -> None:
    """Start the viewer in the background; this terminal goes on."""
    subprocess.Popen(
        argv,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )


def _start_here() -> None:
    """Task 4I.8: open the Start-here guide and offer the guided analysis."""
    viewer = shutil.which("forensic-view")
    if viewer:
        with contextlib.suppress(OSError):
            _open_guide([viewer, "--guide"])
            print(
                "\nThe Start-here guide is opening in its own window. It walks through the "
                "analysis."
            )
            log(TOOL, "guide_opened")
    analyze = shutil.which("forensic-analyze")
    if analyze is None:
        return
    try:
        go = ui.ask_yes_no(
            "Start", "Start the guided analysis now?", default=True, flag="--no-guide"
        )
    except (ui.NonInteractiveError, EOFError, KeyboardInterrupt):
        return
    log(TOOL, "start_analysis_offered", answer="yes" if go else "no")
    if go:
        sys.stdout.flush()
        os.execv(analyze, [analyze])  # noqa: S606 - the guided analysis takes over this terminal


def _record_disks() -> list[str]:
    flags = system.readonly_flags()
    log(TOOL, "readonly_flags", **flags)
    return [
        f"{dev} is writable. The software read-only flag is off for it. If it is evidence, "
        "unplug it and plug it in again; if it is an output drive, that is expected."
        for dev in flags["writable_unexpected"]
    ]


def _record_radios_and_network() -> list[str]:
    out: list[str] = []
    radios = system.rfkill_state()
    log(TOOL, "rfkill", **radios)
    if radios["unblocked"]:
        out.append(
            "A radio is not blocked: " + ", ".join(radios["unblocked"]) + ". Stop, and report "
            "this: AIRLOCK should block every radio."
        )
    net = system.network_state()
    log(TOOL, "network_state", **net)
    if not net["ok"]:
        out.append(
            "A network interface is up or a route exists ("
            + ", ".join(net["up_besides_loopback"] + net["default_routes"])
            + "). AIRLOCK should have no network. Stop and reflash the drive."
        )
    return out


def _record_image_age(age: dict[str, Any]) -> list[str]:
    log(TOOL, "image_age", **age)
    status = age["status"]
    if status == "too_old":
        return [
            f"This AIRLOCK image is {age['age_days']} days old (limit {age['max_age_days']}). "
            "It has no security fixes since it was built. Reflash from a current base image."
        ]
    if status == "clock_before_build":
        return ["The PC clock is earlier than the image build date. Check the clock."]
    if status != "ok":
        return [f"The image build date could not be read ({status}). Its age is unknown."]
    return []


def _asset_warnings(event: str, data: dict[str, Any]) -> list[str]:
    if event == "asset_check_unavailable":
        return ["The ASSETS check is not available on this image. Staged files were not checked."]
    if event == "asset_check_failed":
        return [f"The ASSETS check failed: {data.get('reason', '')}. Staged files may be wrong."]
    if data.get("ok"):
        return []
    problems = data.get("problems") or []
    names = ", ".join(str(p[0]) if isinstance(p, list | tuple) else str(p) for p in problems)
    disabled = ", ".join(str(f) for f in data.get("disabled_features") or [])
    msg = f"ASSETS files missing or changed: {names or 'see the session log'}."
    if disabled:
        msg += f" Turned off: {disabled}."
    return [msg + " Rerun the fetcher on the host computer to restage them."]


def _save_fallback(choice: str, source: str) -> None:
    from airlock_ai import fallback  # noqa: PLC0415 - the AI package is optional

    fallback.save(choice, source)
    log(TOOL, "ai_fallback", choice=choice, source=source)


def _ask_fallback(args: argparse.Namespace, ask: bool, why: str) -> str:
    """Task 4I.3: the model did not run on the card chosen for it. The analyst picks how the AI
    falls back for this boot; asked once per boot, default the processor."""
    from airlock_ai import fallback  # noqa: PLC0415 - the AI package is optional

    if args.ai_fallback or fallback.chosen():
        return fallback.load()["choice"]
    text = (
        "The local AI could not run on the graphics card AIRLOCK chose for it:\n"
        f"  {why}\n\n"
        "Pick how the AI should work until this PC is restarted. AI output (picture "
        "descriptions, summaries, answers about the database) is always labelled and is never "
        "evidence; the rest of AIRLOCK does not use the AI."
    )
    if ask:
        choice = ui.ask_choice(
            "AI fallback",
            text,
            [(c, fallback.HELP[c]) for c in fallback.CHOICES],
            default=fallback.DEFAULT,
            flag="--ai-fallback",
        )
        _save_fallback(choice, "analyst")
    else:
        print(f"== AI fallback ==\n{text}\nUsing the processor (the default; --ai-fallback).\n")
        choice = fallback.DEFAULT
        _save_fallback(choice, "default")
    return choice


def _ai_line(result: dict[str, Any]) -> str:
    speed = result.get("tokens_per_second")
    rate = f", {speed} tokens/s" if speed else ""
    return f"AI: {result.get('tier') or ''} {result.get('why')}{rate}.".replace("AI:  ", "AI: ")


def _ai_check(args: argparse.Namespace | None = None, ask: bool = False) -> tuple[str, list[str]]:
    """Task 4B.13: load the local model once and report where it ran (GPU or CPU) and how fast.

    Task 4I.3: when it did not run on the card chosen for it, the analyst picks the fallback
    and, unless that is "off", the self-test runs once more to show the result.
    """
    say_step("ai")
    result = system.ai_selftest()
    if result is None:
        return "", []
    if result.get("ok") is None:
        return f"AI: {result.get('why')}.", []
    reason = str(result.get("fallback_reason") or "")
    if not result.get("ok") and reason and args is not None:
        choice = _ask_fallback(args, ask, reason)
        if choice == "off":
            return "", [
                f"The AI is off until this PC is restarted, as chosen. Reason: {reason}. The "
                "rest of AIRLOCK is not affected."
            ]
        if choice != "cpu":  # the first test already ran the default
            print("Testing the local AI again with the fallback you chose ...")
            result = system.ai_selftest() or result
        if result.get("answer_correct"):
            return _ai_line(result), [
                f"The AI is not on the graphics card chosen for it ({reason}); it uses the "
                f"fallback you chose ({choice}). Run airlock-check and report the result."
            ]
    if result.get("ok"):
        return _ai_line(result), []
    return "", [
        f"The local AI self-test failed: {result.get('why')}. AI descriptions will be slower or "
        "unavailable; the rest of AIRLOCK is not affected."
    ]


def _summary(path: object, age: dict[str, Any], warnings: list[str], ai_line: str = "") -> None:
    print()
    print("AIRLOCK session started.")
    print(f"Session log: {path}")
    if age.get("build_date"):
        days = age.get("age_days")
        print(
            f"Image: {age.get('version') or 'unknown version'}, built {age['build_date']}", end=""
        )
        print(f" ({days} days ago)." if days is not None else ".")
    if ai_line:
        print(ai_line)
    if warnings:
        print("\nWarnings:")
        for w in warnings:
            print(f"  - {w}")
    else:
        print("No warnings.")
    print(
        "\nNext: open AIRLOCK guided analysis from the menu to examine a drive or an image. "
        "To ask how something works, open AIRLOCK help. The guide is in "
        "/opt/airlock/repo/docs/guide/."
    )


if __name__ == "__main__":
    raise SystemExit(main())
