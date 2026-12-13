"""Run control (tasks 4C.17, 4C.20, 2B.17, 3A.5, 3A.6, 3A.9).

One run, in order:

1. checks: the target is read-only and not mounted; HPA and DCO queries; SSD warning; SMART
   warning before a Full direct run;
2. write tracer starts; SHA-256 and MD5 of the target in one read pass;
3. copy-first mode: make and verify the copy, hash the drive again, then analyse the copy;
4. root opens the target once as a read-only loop device for the sandboxed parsers;
5. filesystem detection, BitLocker unlock if needed;
6. each module in order: skipped when it does not apply (with the reason), a ``.done`` marker
   when it finished, failures shown at once while the run continues;
7. tracer stops; SHA-256 and MD5 again;
8. findings merged, exports built, ``run.json`` finished, ``evidence-report`` called;
9. optional purge of exported copies; ``outputs.sha256`` and its signature written last.

``run.json`` is written after every step, so a killed run can be resumed with ``--resume``.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import sqlite3
import subprocess
import time
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from airlock_common import hashing, jsonio, paths, proc, sessionlog, timeutil
from airlock_hashsets import caselist
from forensic_analyze import case as case_mod
from forensic_analyze import (
    cleanup,
    estimate,
    fsdetect,
    inventory_index,
    mode,
    presets,
    signing,
    skipstep,
    tracer,
)
from forensic_analyze import progress as progress_mod
from forensic_analyze import sandbox as sb
from forensic_analyze import target as target_mod
from forensic_analyze.api import EVIDENCE_HASH_PENDING, ModuleResult, Target, Volume
from forensic_analyze.context import TOOL_NAME, ToolRecorder, build_context, findings_backend
from forensic_analyze.modules import all_modules, load_errors

SCHEMA = 1
EXIT_OK = 0
EXIT_FATAL = 1
EXIT_USAGE = 2
EXIT_INTEGRITY = 3
DONE = ".done"
SAMPLE_BYTES = 1024 * 1024
CONFIG_KEYS = (
    "target",
    "mode",
    "imager",
    "output",
    "preset",
    "modules",
    "carve",
    "carve_pick",
    "case_id",
    "exhibit_id",
    "examiner",
    "authority_ref",
    "notes",
    "agency",
    "write_blocker",
    "blocker_make",
    "blocker_model",
    "blocker_firmware",
    "blocker_report_url",
    "bitlocker_key_file",
    "purge_exports",
    "images_dir",
    "sandbox",
    "hash_before",
    "memory_only",
    "memory_spill",
    "describe_pictures",
    "video_screening",
)

Notify = Callable[[str], None]
Confirm = Callable[[str, str], bool]


class RunAborted(RuntimeError):
    """The run stopped. ``message`` says what failed and what to do next."""

    def __init__(self, message: str, *, run_dir: Path | None = None) -> None:
        super().__init__(message)
        self.run_dir = run_dir


class OutputFull(RunAborted):
    """The output drive filled up."""


class Escalated(RunAborted):
    """forensic-escalate stopped this run (``<run>/ESCALATED`` exists). Nothing more is written."""


# Written by forensic-escalate (airlock_ai.escalate); read here.
ESCALATED_MARKER = "ESCALATED"
PID_FILE = "forensic-analyze.pid"


@dataclass
class RunConfig:
    """Everything that decides what a run does. Saved in ``run.json`` and replayed by --config."""

    target: str
    mode: str = "direct"
    imager: str = "ewf"
    output: str = ""
    preset: str = "quick"
    modules: list[str] = field(default_factory=list)
    # Carving is chosen, never implied by a preset (task 4H.4): "no" or a level.
    carve: str = "no"
    # Level "chosen" (task 4H.6): the kinds of find to keep (presets.CARVE_FAMILIES).
    carve_pick: list[str] = field(default_factory=list)
    case_id: str = ""
    exhibit_id: str = ""
    examiner: str = ""
    authority_ref: str = ""
    notes: str = ""
    agency: str = ""
    write_blocker: str = "unknown"
    blocker_make: str = ""
    blocker_model: str = ""
    blocker_firmware: str = ""
    blocker_report_url: str = ""
    bitlocker_key_file: str = ""
    purge_exports: bool = False
    images_dir: str = ""
    sandbox: str = ""
    # Direct mode: also hash the target before the modules run (two full read passes). Without
    # it the target is hashed once, after them (decision log 2026-11-25). Image mode always
    # hashes before (the copy is checked against it) and after.
    hash_before: bool = False
    # Task 4K.3: "anchor" checks a drive the case hashed in full before against that hash
    # (serial, size, first and last MiB) instead of hashing it again; "full" hashes it.
    drive_check: str = "full"
    # Task 4K.7: a run with no steps that hashes the drive in full and compares it with the
    # case's anchor, with a signed record of every run of the case.
    close_case: bool = False
    # Task 4I.18: files the steps read are kept in memory only, never on the output drive;
    # a file too big for memory gets a temporary copy ("temp") or is left out ("skip").
    memory_only: bool = False
    memory_spill: str = "temp"
    # Task 4M.7: "sample" describes every flagged picture that may be described and about
    # ``describe.sample_pictures`` (AI configuration) of the cleared ones, the rest on request
    # (``--describe-more``); "all" describes every cleared picture in the run.
    describe_pictures: str = "sample"
    # Task 4N.11: "quick" samples each video (never a clearance); "full" screens all of it.
    video_screening: str = "quick"

    def two_hashes(self) -> bool:
        return self.mode == "image" or self.hash_before

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RunConfig:
        known = {k: data[k] for k in CONFIG_KEYS if k in data}
        if "modules" in known and not isinstance(known["modules"], list):
            known["modules"] = [m for m in str(known["modules"]).split(",") if m]
        if "carve" not in known:
            # A run recorded before carving became its own choice (task 4H.4): Full, or a
            # custom list naming it, was that choice then, and resuming the run keeps it.
            listed = [m for m in known.get("modules") or [] if m != presets.CARVE]
            had = known.get("preset") == "full" or listed != list(known.get("modules") or [])
            known["carve"] = "all" if had else "no"
            known["modules"] = listed
        return cls(**known)


@dataclass
class RunInputs:
    """Per-run answers that are recorded but not replayed (who, when, under what authority)."""

    authority: case_mod.AuthorityAck
    clock: case_mod.ClockRecord
    blocker: target_mod.BlockerRecord
    argv: list[str]
    accept_smart_warning: bool = False
    deviations: list[str] = field(default_factory=list)
    # Task 4K.2: the earlier runs of the case on the same drive that this run adds to.
    builds_on: list[str] = field(default_factory=list)


@dataclass
class Outcome:
    exit_code: int
    run_dir: Path
    message: str
    doc: dict[str, Any]


@dataclass
class CarveRequest:
    """What a carving follow-up to a finished run is asked to do (task 4H.7)."""

    level: str = ""  # for a run that was not carved: index, chosen or all
    pick: list[str] = field(default_factory=list)  # kinds of find to keep
    ids: list[str] = field(default_factory=list)  # entries of the run's carve index to keep
    force: bool = False


@dataclass
class DescribeRequest:
    """What a describe-more follow-up to a finished run is asked to do (task 4M.7)."""

    count: int | None = None  # about this many more pictures; None: every one in scope
    folder: str = ""  # only pictures in this folder of the drive ("" for the whole drive)
    force: bool = False
    # Task 4N.11: "videos" asks for the whole-video screening of sampled videos instead.
    what: str = "pictures"


# How a follow-up is named in messages, by its ``kind``.
FOLLOWUP_WORDS = {"carve": "carving", "describe": "describe-more", "video": "video-screening"}
DESCRIBE_MORE = "describe_more"  # the step a describe-more follow-up runs (modules/images.py)


def sample_hash(path: str, size: int) -> dict[str, Any]:
    """SHA-256 over the target's first and last MiB: a quick check that it is the same one."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read(SAMPLE_BYTES))
        if size > 2 * SAMPLE_BYTES:
            fh.seek(size - SAMPLE_BYTES)
            h.update(fh.read(SAMPLE_BYTES))
    return {"bytes_each_end": SAMPLE_BYTES, "sha256": h.hexdigest()}


# What identifies a volume; a run recorded before a field was added (``role``, task 4I.23) is
# still the same target.
VOLUME_KEYS = ("index", "offset_bytes", "size_bytes", "fs_type", "label", "bitlocker")


def _same_volumes(now: list[dict[str, Any]], recorded: list[dict[str, Any]]) -> bool:
    def key(vs: list[dict[str, Any]]) -> list[tuple[Any, ...]]:
        return [tuple(v.get(k) for k in VOLUME_KEYS) for v in vs]

    return key(now) == key(recorded)


def new_run_id() -> str:
    return f"R-{timeutil.compact()}-{secrets.token_hex(3)}"


def _is_full_disk(exc: BaseException) -> bool:
    return isinstance(exc, OSError) and exc.errno in (errno.ENOSPC, errno.EDQUOT)


class Run:
    """One analysis run. Create with ``Run.start`` or ``Run.resume``, then call ``execute``."""

    def __init__(
        self,
        cfg: RunConfig,
        inputs: RunInputs,
        run_dir: Path,
        doc: dict[str, Any],
        *,
        notify: Notify,
        confirm: Confirm,
        resumed: bool,
    ) -> None:
        self.cfg = cfg
        self.inputs = inputs
        self.run_dir = run_dir
        self.doc = doc
        self.notify = notify
        self.confirm = confirm
        self.resumed = resumed
        self.skip_hint = False  # task 4I.16: the terminal listens for "s"
        self.doing = "starting"  # task 4J.3: named in the record if the analyst stops the run
        # Task 4J.6: told the results page's path when the results can be read before the hash.
        self.on_results_ready: Callable[[Path], None] | None = None
        self.run_id: str = doc["run_id"]
        self.logs = run_dir / "logs"
        self.log_path = self.logs / "run.jsonl"
        self.output_root = Path(cfg.output)
        self._lock_fh: Any = None
        self.handles: list[sb.EvidenceHandle] = []

    # -- construction --------------------------------------------------------------------------

    @classmethod
    def start(cls, cfg: RunConfig, inputs: RunInputs, *, notify: Notify, confirm: Confirm) -> Run:
        run_id = new_run_id()
        case_id = case_mod.safe_id(cfg.case_id or "CASE")
        run_dir = Path(cfg.output) / "cases" / case_id / run_id
        try:
            (run_dir / "logs").mkdir(parents=True, exist_ok=False)
            (run_dir / "modules").mkdir()
        except OSError as exc:
            if _is_full_disk(exc):
                raise OutputFull(
                    "The output drive is full. Free some space and try again."
                ) from exc
            raise RunAborted(f"Cannot create the run folder {run_dir}: {exc.strerror}.") from exc
        doc: dict[str, Any] = {
            "schema": SCHEMA,
            "tool": TOOL_NAME,
            "run_id": run_id,
            "status": "running",
            "config": cfg.to_dict(),
            "argv": inputs.argv,
            "case": {
                "case_id": case_id,
                "exhibit_id": cfg.exhibit_id,
                "examiner": cfg.examiner,
                "authority_ref": cfg.authority_ref,
                "notes": cfg.notes,
                "agency": cfg.agency,
            },
            "authority_ack": inputs.authority.to_dict(),
            "clock": inputs.clock.to_dict(),
            "write_blocker": inputs.blocker.to_dict(),
            "errors": [],
            "deviations": list(inputs.deviations),
            "builds_on": list(inputs.builds_on),
            "warnings": [],
            "resumes": [],
            "modules": [],
            "tools": [],
            "tool_versions": {},
            "models": [],
        }
        return cls(cfg, inputs, run_dir, doc, notify=notify, confirm=confirm, resumed=False)

    @classmethod
    def resume(
        cls, run_dir: Path, inputs: RunInputs | None, *, notify: Notify, confirm: Confirm
    ) -> Run:
        path = run_dir / "run.json"
        if not path.exists():
            raise RunAborted(f"{run_dir} has no run.json. Check the folder name and try again.")
        doc = jsonio.load_json(path)
        if doc.get("status") == "complete":
            raise RunAborted(f"Run {doc.get('run_id')} is already complete. Nothing to resume.")
        if doc.get("status") == "escalated" or (run_dir / ESCALATED_MARKER).exists():
            raise RunAborted(
                f"Run {doc.get('run_id')} was stopped by forensic-escalate and cannot be resumed. "
                "Follow your escalation procedure.",
                run_dir=run_dir,
            )
        cfg = RunConfig.from_dict(doc.get("config", {}))
        cfg.output = str(run_dir.parents[2])
        clock = case_mod.ClockRecord(**_clock_fields(doc.get("clock", {})))
        clock.monotonic_start = round(time.monotonic(), 6)
        clock.mark("resumed")
        ack = case_mod.AuthorityAck(**doc.get("authority_ack", {}))
        blocker = target_mod.BlockerRecord(**doc.get("write_blocker", {}))
        merged = RunInputs(
            authority=ack,
            clock=clock,
            blocker=blocker,
            argv=inputs.argv if inputs else [],
            accept_smart_warning=bool(inputs and inputs.accept_smart_warning),
        )
        doc.setdefault("resumes", []).append(
            {"utc": timeutil.iso(), "argv": merged.argv, "previous_status": doc.get("status")}
        )
        doc["status"] = "running"
        return cls(cfg, merged, run_dir, doc, notify=notify, confirm=confirm, resumed=True)

    @classmethod
    def reopen(cls, run_dir: Path, argv: list[str], *, notify: Notify, confirm: Confirm) -> Run:
        """A finished run, opened for a follow-up (task 4H.7). Nothing is written yet."""
        path = run_dir / "run.json"
        if not path.exists():
            raise RunAborted(f"{run_dir} has no run.json. Check the folder name and try again.")
        real = run_dir.resolve()
        if len(real.parents) < 3 or real.parents[1].name != "cases":
            raise RunAborted(f"{run_dir} is not a run folder under <output>/cases/.")
        doc = jsonio.load_json(path)
        if doc.get("status") == "escalated" or (run_dir / ESCALATED_MARKER).exists():
            raise RunAborted(
                f"Run {doc.get('run_id')} was stopped by forensic-escalate; nothing can be "
                "added to it. Follow your escalation procedure."
            )
        if doc.get("status") != "complete":
            raise RunAborted(
                f"Run {doc.get('run_id')} is not finished. Finish it first: "
                f"forensic-analyze --resume {run_dir}"
            )
        cfg = RunConfig.from_dict(doc.get("config", {}))
        cfg.output = str(real.parents[2])
        inputs = RunInputs(
            authority=case_mod.AuthorityAck(**doc.get("authority_ack", {})),
            clock=case_mod.ClockRecord(**_clock_fields(doc.get("clock", {}))),
            blocker=target_mod.BlockerRecord(**doc.get("write_blocker", {})),
            argv=argv,
        )
        # ``resumed``: a decrypted working copy or a stale loop device of this run is reused.
        return cls(cfg, inputs, real, doc, notify=notify, confirm=confirm, resumed=True)

    # -- persistence ---------------------------------------------------------------------------

    def save(self) -> None:
        self.doc["clock"] = self.inputs.clock.to_dict()
        if (self.run_dir / ESCALATED_MARKER).exists():
            # Never overwrite what forensic-escalate recorded.
            self.doc["status"] = "escalated"
            with contextlib.suppress(OSError, ValueError):
                on_disk = jsonio.load_json(self.run_dir / "run.json")
                if "escalation" in on_disk:
                    self.doc["escalation"] = on_disk["escalation"]
        try:
            jsonio.dump_json(self.run_dir / "run.json", self.doc)
        except OSError as exc:
            if _is_full_disk(exc):
                raise OutputFull(self._full_message(), run_dir=self.run_dir) from exc
            raise

    def _full_message(self) -> str:
        return (
            "The output drive is full. Free space (or use a larger drive), then continue with "
            f"forensic-analyze --resume {self.run_dir}"
        )

    def event(self, event: str, **fields: Any) -> None:
        rec = {"ts": timeutil.iso(), "event": event, "run_id": self.run_id, **fields}
        try:
            jsonio.append_line(self.log_path, rec)
        except OSError as exc:
            if _is_full_disk(exc):
                raise OutputFull(self._full_message(), run_dir=self.run_dir) from exc
            raise
        # The session log is on the root filesystem; the run log above is the record.
        with contextlib.suppress(OSError):
            sessionlog.log_event(TOOL_NAME, event, run_id=self.run_id, **fields)

    def session_event(self, event: str, **fields: Any) -> None:
        with contextlib.suppress(OSError):
            sessionlog.log_event(TOOL_NAME, event, run_id=self.run_id, **fields)

    def deviation(self, text: str) -> None:
        self.doc["deviations"].append(text)
        self.event("deviation", text=text)

    def warn(self, text: str) -> None:
        self.doc["warnings"].append(text)
        self.notify(text)
        self.event("warning", text=text)

    def error(self, where: str, text: str) -> None:
        self.doc["errors"].append({"where": where, "error": text, "utc": timeutil.iso()})
        self.event("error", where=where, error=text)

    def _lock(self) -> None:
        self.logs.mkdir(parents=True, exist_ok=True)
        # The lock lives beside the run folder so it never appears in outputs.sha256.
        fh = open(self.run_dir.parent / f".{self.run_id}.lock", "w")  # noqa: SIM115
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            fh.close()
            raise RunAborted(
                f"Run {self.run_id} is already running in another window. Wait for it to finish."
            ) from exc
        self._lock_fh = fh

    # -- main ----------------------------------------------------------------------------------

    def execute(self) -> Outcome:
        self._lock()
        pid_file = self.run_dir / PID_FILE
        pid_file.write_text(f"{os.getpid()}\n", encoding="ascii")
        try:
            return self._execute()
        except Escalated:
            self._release_handles()
            self.doc["status"] = "escalated"
            self.save()
            raise
        except OutputFull:
            self._release_handles()
            self.doc["status"] = "incomplete"
            with contextlib.suppress(OutputFull):
                self.save()
            raise
        except RunAborted:
            self._release_handles()
            self.doc["status"] = "stopped"
            self.save()
            raise
        except KeyboardInterrupt:
            # Task 4J.3: a stop by the analyst is recorded with what was running.
            self._release_handles()
            self.doc["status"] = "stopped"
            stop = {"utc": timeutil.iso(), "by": "operator (Ctrl+C twice)", "during": self.doing}
            self.doc.setdefault("stops", []).append(stop)
            self.event("run_stopped_by_operator", during=self.doing)
            with contextlib.suppress(OSError):
                self.save()
            raise
        finally:
            self._release_handles()
            pid_file.unlink(missing_ok=True)
            self._drop_lock()

    def _drop_lock(self) -> None:
        if self._lock_fh is not None:
            self._lock_fh.close()
            Path(self._lock_fh.name).unlink(missing_ok=True)
            self._lock_fh = None

    def _execute(self) -> Outcome:
        cand, recorder = self._begin()
        trace = self._start_tracer(cand)
        # A drive read directly is hashed once, after the modules; its writes are counted by the
        # tracer. An image file has no tracer, so the two hashes are its only check.
        passes = 2 if self.cfg.two_hashes() or cand.kind != "device" else 1
        anchor = self._anchor_check(cand) if passes == 1 else None
        if anchor is not None:
            passes = 0  # task 4K.3: checked against the case's anchor, not hashed
        self.doc.setdefault("hashes", {})["passes"] = passes
        if passes == 2:
            before = self._hash_first(cand, "before")
        elif anchor is not None:
            self._probe_readable(cand)
            before = {"sha256": anchor["sha256"], "md5": anchor.get("md5") or ""}
        else:
            self._probe_readable(cand)
            before = {"sha256": EVIDENCE_HASH_PENDING}
        self.save()
        analysis_path, analysis_kind = cand.path, cand.kind
        if self.cfg.mode == "image":
            analysis_path = self._make_image(cand, before)
            analysis_kind = "image"
            if trace is not None:
                self._finish_trace(trace, "target")
                trace = None
            self._hash_after(cand, key="after")
            self.save()
        handle, copy_trace = self._prepare_handle(analysis_path, analysis_kind, recorder)
        tgt = self._build_target(handle, recorder, cand, before, analysis_kind)
        self._run_modules(tgt, recorder)
        self._check_escalated()
        if self.doc["hashes"].get("passes") == 1:
            # Results first: findings and exports now, with the hash filled in after it is taken.
            self._merge_and_export()
            self.save()
            self.notify(
                f"Results are ready to read in {self.run_dir}. The drive is hashed next; the "
                "files get its hash and are signed when that finishes."
            )
            home = self.results_pages(hash_pending=True)
            if home is not None:
                self.notify(f"Results page (drive hash still running): {home.as_uri()}")
                if self.on_results_ready is not None:
                    self.on_results_ready(home)
        self._after_modules(cand, trace, copy_trace, recorder)
        self._check_escalated()
        return self._finish()

    def _anchor_check(self, cand: target_mod.Candidate) -> dict[str, Any] | None:
        """Task 4K.3: the case's anchor for this drive when the run checks the drive against it
        instead of hashing it (``hashes.method = "anchor"``); None means hash it in full.

        The drive must be the anchor's by serial, size and the SHA-256 of its first and last
        MiB, or the run stops before any step (fail closed). Without an anchor, or without a
        sample to compare, the drive is hashed in full and the run says why."""
        from forensic_analyze import caserecord  # noqa: PLC0415

        hashes = self.doc.setdefault("hashes", {})
        if hashes.get("method") == "anchor":
            return dict(hashes["anchor"])  # a resume: _same_target checked the drive
        if self.cfg.drive_check != "anchor" or self.cfg.close_case:
            return None
        drive = caserecord.for_target(self.output_root, self.doc["case"]["case_id"],
                                      cand.to_dict())  # fmt: skip
        anchor = (drive or {}).get("anchor")
        sample = ((drive or {}).get("identity") or {}).get("sample") or {}
        if not anchor or not sample.get("sha256"):
            why = ("the case has no full hash of this drive yet" if not anchor
                   else "the anchor run recorded no sample of the drive's ends")  # fmt: skip
            self.notify(f"The drive is hashed in full: {why}.")
            self.event("anchor_check_not_possible", reason=why)
            return None
        now = sample_hash(cand.path, cand.size_bytes)
        if now.get("sha256") != sample["sha256"] or now.get("bytes_each_end") != sample.get(
            "bytes_each_end"
        ):
            self.event("anchor_check_failed", anchor=anchor["run_id"])
            raise RunAborted(
                f"This drive does not match the case's anchor run {anchor['run_id']}: its first "
                "and last MiB differ, so it is not the drive hashed there or it has changed. "
                "Nothing was analysed. Check that it is the right drive, or run with "
                "--drive-check full.",
                run_dir=self.run_dir,
            )
        hashes.update(
            method="anchor",
            anchor=dict(anchor),
            check={
                "serial": cand.serial,
                "size_bytes": cand.size_bytes,
                "sample_sha256": now["sha256"],
                "bytes_each_end": now.get("bytes_each_end"),
                "utc": timeutil.iso(),
            },
        )
        self.notify(
            f"Same drive as the case's anchor run {anchor['run_id']} (serial, size and its first "
            "and last MiB). It is not hashed again; close the case to hash it in full."
        )
        self.event("drive_checked_against_anchor", anchor=anchor["run_id"])
        return dict(anchor)

    def _close_case(self) -> None:
        """Task 4K.7: compare this run's full hash of the drive with the case's anchor and
        record every run of the case (``run.json`` ``closing``); a hash that differs, or no
        anchor to compare with, is an integrity problem of this run (fail closed)."""
        from forensic_analyze import caserecord  # noqa: PLC0415

        rec = caserecord.build(self.run_dir.parent)
        drive = caserecord.drive_of(rec, self.doc.get("target") or {}) or {}
        anchor = drive.get("anchor")
        h = caserecord.full_hash(self.doc) or {}
        match = bool(
            anchor
            and h.get("sha256") == anchor.get("sha256")
            and (not anchor.get("md5") or h.get("md5") == anchor.get("md5"))
        )
        mine = set(drive.get("runs") or [])
        closing = {
            "utc": timeutil.iso(),
            "anchor": anchor,
            "sha256": h.get("sha256"),
            "md5": h.get("md5"),
            "match": match if anchor else None,
            "runs": [
                {k: r.get(k) for k in ("run_id", "status", "used", "not_used", "drive_check")}
                for r in rec["runs"]
                if r["run_id"] != self.run_id and (r["run_id"] in mine or not r.get("used"))
            ],
        }
        self.doc["closing"] = closing
        problems = self.doc.setdefault("integrity", {"ok": True, "problems": []})["problems"]
        if not anchor:
            problems.append("the case has no full hash of this drive to compare with")
        elif not h.get("sha256"):
            problems.append("the drive could not be hashed in full to close the case")
        elif not match:
            problems.append(
                f"the drive's hash differs from the case's anchor (run {anchor['run_id']}): "
                "it changed between the first run and this one"
            )
        self.doc["integrity"]["ok"] = not problems
        self.event("case_closed", match=closing["match"], runs=len(closing["runs"]))
        if anchor and match:
            self.notify(
                f"Case closed: the drive's hash matches the anchor run {anchor['run_id']}, so it "
                f"did not change across the case's {len(closing['runs']) + 1} runs."
            )
        else:
            self.warn("Case closing: " + "; ".join(problems) + ".")

    def _file_list_input(self, planned: list[str], names: list[str]) -> list[str]:
        """Task 4K.4: a step that reads the file list in a run without the inventory step gets
        the list of an earlier run of the case on the same drive, checked against that run's
        signed list and copied into this run (``run.json`` ``inputs_from``); with none usable,
        the inventory step runs first."""
        from forensic_analyze import caserecord  # noqa: PLC0415

        needs = [m for m in planned if m in presets.NEEDS_FILE_LIST]
        if not needs or presets.FILE_LIST in planned or presets.FILE_LIST not in names:
            return planned
        here = inventory_index.index_path(self.run_dir)
        if self.doc.get("inputs_from") and here.is_file():
            return planned  # a resume: copied before the stop
        rel = here.relative_to(self.run_dir).as_posix()
        target = self.doc.get("target") or {}
        sample = (target.get("sample") or {}).get("sha256")
        drive = caserecord.for_target(self.output_root, self.doc["case"]["case_id"], target)
        why = "no earlier run of the case on this drive"
        for run_id in reversed((drive or {}).get("runs") or []):
            src = self.run_dir.parent / run_id
            try:
                doc = jsonio.load_json(src / "run.json")
                problems = signing.verify_files(src, [rel, "run.json"])
            except (OSError, ValueError) as exc:
                why = f"{run_id}: {exc}"
                continue
            step = next((m for m in doc.get("modules") or [] if m.get("name") == presets.FILE_LIST),
                        {})  # fmt: skip
            if step.get("status") != "ok" or problems:
                why = f"{run_id}: " + ("; ".join(problems) or "its file list step did not finish")
                continue
            if (
                not sample
                or ((doc.get("target") or {}).get("sample") or {}).get("sha256") != sample
            ):
                why = f"{run_id}: the drive's first and last MiB do not match that run's"
                continue
            here.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src / rel, here)
            rec = {"what": "file list", "path": rel, "run_id": run_id,
                   "sha256": hashing.sha256_file(here), "for": needs}  # fmt: skip
            if rec["sha256"] != signing.listed_digests(src)[rel]:
                here.unlink()
                why = f"{run_id}: the file list changed while it was copied"
                continue
            self.doc.setdefault("inputs_from", []).append(rec)
            self.event("input_from_earlier_run", source_run=run_id, what=rec["what"],
                       sha256=rec["sha256"])  # fmt: skip
            self.notify(
                f"The file list comes from run {run_id} of this case (same drive, checked against "
                "that run's signature); the file list step is not run again."
            )
            return planned
        self.notify(
            f"The file list step runs first: {', '.join(needs)} read it, and no earlier list "
            f"could be used ({why})."
        )
        self.event("file_list_step_added", reason=why, needed_by=needs)
        wanted = {*planned, presets.FILE_LIST}
        return [n for n in names if n in wanted] + [n for n in planned if n not in names]

    def _check_escalated(self) -> None:
        """Stop at once if forensic-escalate ran: no more modules, merge, export or signing."""
        if (self.run_dir / ESCALATED_MARKER).exists():
            self.event("escalated_stop")
            raise Escalated(
                "Run stopped: forensic-escalate was used. Nothing more was written. "
                "Follow your escalation procedure.",
                run_dir=self.run_dir,
            )

    def _begin(self) -> tuple[target_mod.Candidate, ToolRecorder]:
        cfg = self.cfg
        self.event("run_resume" if self.resumed else "run_start", target=cfg.target, mode=cfg.mode)
        if cfg.mode == "direct":
            self.notify(mode.DIRECT_WARNING)
        try:
            cand = target_mod.resolve(cfg.target)
            target_mod.require_readonly(cand)
        except target_mod.TargetError as exc:
            raise RunAborted(str(exc), run_dir=self.run_dir) from exc
        self._record_target(cand)
        self.save()
        recorder = ToolRecorder(
            sb.Sandbox(method=cfg.sandbox or None, ro_paths=self._ro_paths()), self.log_path
        )
        self.doc["sandbox"] = recorder.sandbox.describe()
        recorder.records = list(self.doc.get("tools", []))  # keep records from before a resume
        return cand, recorder

    def _prepare_handle(
        self, path: str, kind: str, recorder: ToolRecorder
    ) -> tuple[sb.EvidenceHandle, tracer.WriteTracer | None]:
        handle = self._open_handle(path, recorder)
        self._hand_to_sandbox(handle, recorder)
        copy_trace = None
        if kind == "image":
            copy_trace = tracer.WriteTracer(
                handle.loop_device or None,
                reason_if_none="image file without a loop device, checked by hash",
            )
            copy_trace.start()
        return handle, copy_trace

    @staticmethod
    def _hand_to_sandbox(handle: sb.EvidenceHandle, recorder: ToolRecorder) -> None:
        recorder.sandbox.devices = [handle.path] if handle.method == "ro_loop" else []
        if handle.method == "path":
            recorder.sandbox.ro_paths.append(str(Path(handle.path).parent))

    def _build_target(
        self,
        handle: sb.EvidenceHandle,
        recorder: ToolRecorder,
        cand: target_mod.Candidate,
        before: dict[str, Any],
        kind: str,
    ) -> Target:
        volumes = self._detect(handle, recorder, cand)
        if any(v.bitlocker for v in volumes):
            handle, volumes = self._unlock(handle, recorder, cand)
        self.doc["volumes"] = [asdict(v) for v in volumes]
        tgt = Target(
            path=Path(handle.path),
            kind="device" if kind == "device" else "image",
            evidence_id=target_mod.evidence_id(cand, self.cfg.exhibit_id),
            sha256=before.get("sha256", ""),
            md5=before.get("md5", ""),
            size_bytes=cand.size_bytes,
            model=cand.model,
            serial=cand.serial,
            volumes=tuple(volumes),
        )
        self.doc["target"]["evidence_id"] = tgt.evidence_id
        self.save()
        return tgt

    def _after_modules(
        self,
        cand: target_mod.Candidate,
        trace: tracer.WriteTracer | None,
        copy_trace: tracer.WriteTracer | None,
        recorder: ToolRecorder,
    ) -> None:
        self._release_handles()
        if copy_trace is not None:
            self.doc.setdefault("write_requests", {})["analysis_copy"] = copy_trace.stop().to_dict()
        if trace is not None:
            self._finish_trace(trace, "target")
        once = self.doc.get("hashes", {}).get("passes") == 1
        if self.doc.get("hashes", {}).get("method") == "anchor":
            pass  # task 4K.3: checked against the anchor at the start; not hashed
        elif self.cfg.mode == "direct" and not once:
            self._hash_after(cand, key="after")
        elif self.cfg.mode == "direct":
            self._hash_once(cand)
        else:
            img = self.doc.get("image", {})
            if img.get("image_path"):
                self.doc["image"]["files_sha256_after"] = _files_sha256(
                    Path(img["image_path"]).parent, img.get("files", [])
                )
        self._integrity()
        self.doc["tools"] = recorder.records
        self.doc["tool_versions"] = recorder.versions()
        self.save()

    def _finish(self) -> Outcome:
        if self.cfg.close_case:
            self._close_case()
        if not self._fill_hash():
            self._merge_and_export()
        self._summary()
        case_mod.finish_clock(self.inputs.clock)
        self.doc["status"] = "complete"
        self.doc["finished_utc"] = timeutil.iso()
        self.save()
        self._report()
        if self.cfg.purge_exports:
            res = cleanup.purge_exports(self.run_dir)
            self.doc["purge"] = res.to_dict()
            self.event("purged_exports", **res.to_dict())
        self.doc["signing"] = self._signing_plan()
        self.save()
        code = EXIT_OK if self.doc["integrity"]["ok"] else EXIT_INTEGRITY
        self.event("run_complete", exit_code=code)
        # Nothing in the run folder changes after this point; later events go to the session log.
        skipstep.clear(self.run_dir)  # a skip asked for after the last step is not kept
        with self._phase(
            "Signing the results",
            "Signing the results: every file of the run is hashed and the list signed.",
        ) as phase:
            t0 = time.monotonic()
            sign = signing.hash_and_sign(self.run_dir, self.output_root)
            phase.note(f"Signed ({progress_mod.duration_text(time.monotonic() - t0)}).")
        self.session_event("outputs_signed", **sign.to_dict())
        if sign.error:
            self.notify(f"Outputs were hashed but not signed: {sign.error}")
        home = self.results_pages()
        msg = (
            f"Run {self.run_id} complete. Results: {self.run_dir}"
            if code == EXIT_OK
            else f"Run {self.run_id} finished with integrity warnings; read run.json in "
            f"{self.run_dir} before relying on it."
        )
        if home is not None:
            msg += f"\nResults page: {home.as_uri()}"
        return Outcome(code, self.run_dir, msg, {**self.doc, "home_page": str(home or "")})

    def results_pages(self, *, hash_pending: bool = False) -> Path | None:
        """Task 4J.4: the review page and the home page, beside the run (never in it); the
        home page's path, or None when they could not be written (the run is not affected)."""
        from forensic_analyze import homepage, review  # noqa: PLC0415 - only at the end

        with self._phase(
            "Writing the results page",
            "Writing the results page and the review page (beside the run, not part of it).",
        ) as phase:
            t0 = time.monotonic()
            try:
                review.build(self.run_dir, hash_pending=hash_pending)
                home = homepage.build(self.run_dir, hash_pending=hash_pending)
            except (review.ReviewError, OSError, ValueError, sqlite3.Error) as exc:
                self.notify(f"The results page could not be written: {exc}")
                self.session_event("results_page_failed", error=str(exc))
                return None
            phase.note(
                f"Results page written ({progress_mod.duration_text(time.monotonic() - t0)})."
            )
        self.session_event("results_page_written", path=str(home), hash_pending=hash_pending)
        if not hash_pending:
            self.case_record()
        return home

    def case_record(self) -> Path | None:
        """Task 4K.1: ``case.json`` beside the case's runs, rebuilt from them once this run is
        signed; None when it could not be written (the run is not affected)."""
        from forensic_analyze import casepage, caserecord, caseview, review  # noqa: PLC0415

        try:
            out = caserecord.write(self.run_dir.parent)
            record = jsonio.load_json(out)
        except (OSError, ValueError) as exc:
            self.notify(f"The case record could not be written: {exc}")
            self.session_event("case_record_failed", error=str(exc))
            return None
        self.session_event("case_record_written", path=str(out))
        try:  # task 4K.5: the runs laid together, then the case page that links them
            with self._phase(
                "Laying the case's runs together",
                "Laying the case's runs together for one review page (beside the runs).",
            ) as phase:
                t0 = time.monotonic()
                page = caseview.build_all(self.run_dir.parent, record)
                phase.note(
                    "Not needed: this is the case's only usable run."
                    if page is None
                    else f"Done ({progress_mod.duration_text(time.monotonic() - t0)})."
                )
        except (review.ReviewError, OSError, ValueError, sqlite3.Error) as exc:
            self.notify(f"The case's combined results could not be written: {exc}")
            self.session_event("case_view_failed", error=str(exc))
        self._case_report()
        try:
            casepage.build(self.run_dir.parent, record)
        except (OSError, ValueError) as exc:
            self.notify(f"The case page could not be written: {exc}")
            self.session_event("case_page_failed", error=str(exc))
        return out

    # -- steps ---------------------------------------------------------------------------------

    def _ro_paths(self) -> list[str]:
        out = [str(self.run_dir)]
        assets = paths.assets_dir()
        if assets.is_dir():
            out.append(str(assets))
        return out

    def _record_target(self, cand: target_mod.Candidate) -> None:
        info: dict[str, Any] = {**cand.to_dict(), "readonly_flag": cand.readonly}
        prev = self.doc.get("target")
        if prev and self.resumed:
            same = prev.get("size_bytes") == cand.size_bytes and prev.get("serial") == cand.serial
            if not same:
                raise RunAborted(
                    "The target attached now is not the one this run started on "
                    "(size or serial differ). Attach the original drive and resume again."
                )
            return
        if cand.kind == "device":
            rot = target_mod.rotational(cand.path)
            info["rotational"] = rot
            if rot is False:
                info["ssd_warning"] = target_mod.SSD_WARNING
                self.warn(target_mod.SSD_WARNING)
            info["hpa_dco"] = target_mod.hpa_dco(cand)
            hpa = info["hpa_dco"].get("hpa", {})
            if hpa.get("hpa_enabled"):
                self.warn(
                    f"The drive has a Host Protected Area of {hpa.get('hidden_sectors')} "
                    "sectors. It was logged, not removed; data there is not analysed."
                )
            if info["hpa_dco"].get("dco_hidden"):
                self.warn("The drive reports a Device Configuration Overlay. It was logged only.")
            heavy = self.cfg.preset == "full" or self.cfg.carve != "no"
            if heavy and self.cfg.mode == "direct":
                smart = target_mod.smart_check(cand)
                info["smart"] = smart
                if smart.get("available") and smart.get("warning"):
                    text = target_mod.smart_warning_text(smart)
                    self.warn(text)
                    if not (self.inputs.accept_smart_warning or self.confirm("Drive health", text)):
                        raise RunAborted(
                            "Stopped before a Full or carving run on a drive with SMART warnings. "
                            "Use --mode image --imager ddrescue, or pass --yes to go ahead anyway."
                        )
                    self.deviation("Full or carving direct run on a drive with SMART warnings")
        with contextlib.suppress(OSError):
            info["sample"] = sample_hash(cand.path, cand.size_bytes)
        self.doc["target"] = info

    def _start_tracer(self, cand: target_mod.Candidate) -> tracer.WriteTracer | None:
        if cand.kind != "device":
            return None
        tr = tracer.WriteTracer(cand.path, blktrace_dir=self.logs / "blktrace")
        stored = self.doc.get("write_requests", {}).get("target", {}).get("before")
        tr.start()
        if self.resumed and stored and tr.stat is not None:
            if all(tr.result.before.get(k, 0) >= v for k, v in stored.items()):
                tr.result.before = stored  # counters survived: the whole run is covered
            else:
                self.deviation(
                    "write counters were reset between the interruption and the resume "
                    "(drive replugged?); requests in that gap were not counted"
                )
        self.doc.setdefault("write_requests", {})["target"] = tr.result.to_dict()
        return tr

    def _finish_trace(self, tr: tracer.WriteTracer, key: str) -> None:
        res = tr.stop()
        self.doc.setdefault("write_requests", {})[key] = res.to_dict()
        if res.write_requests:
            self.warn(
                f"The tracer counted {res.write_requests} write requests to the target. "
                "Expected 0. Treat the target as changed and record why."
            )

    def _probe_readable(self, cand: target_mod.Candidate) -> None:
        """Read the target's first MiB, so a drive that cannot be read stops before any module."""
        try:
            with open(cand.path, "rb") as fh:
                fh.read(1024 * 1024)
        except OSError as exc:
            raise RunAborted(
                f"The target could not be read at all ({exc.strerror or exc}). "
                "Check the cable and the write blocker, then try again.",
                run_dir=self.run_dir,
            ) from exc

    def _hash_drive(self, cand: target_mod.Candidate, what: str) -> dict[str, Any]:
        """Task 4J.1: a whole-drive hash that says how long it takes and then how far it is."""
        size = int(cand.size_bytes or 0)
        self.doing = "hashing the drive"
        if size:
            self.notify(
                f"{what} It reads all {progress_mod.size_text(size)} of it: "
                f"{progress_mod.read_time_text(size, estimate.READ_MB_S)} at "
                f"{estimate.READ_MB_S:.0f} MB/s. Progress is shown every 30 seconds."
            )
        else:
            self.notify(f"{what} Progress is shown every 30 seconds.")
        tracker = progress_mod.Tracker(
            "Hashing the drive", self.notify, self.run_dir / "logs" / "progress.json"
        )
        with tracker:
            return _hash_or_error(
                Path(cand.path), progress=lambda n: tracker.update(n, size, "bytes")
            )

    def _hash_once(self, cand: target_mod.Candidate) -> None:
        """The only hash of a drive read directly, taken after the modules (``hashes.after``)."""
        hashes = self.doc.setdefault("hashes", {})
        hashes["after"] = self._hash_drive(
            cand, f"Hashing {cand.path} (SHA-256 and MD5, one read pass) to record it."
        )
        if hashes["after"].get("error"):
            self.error("hash_after", hashes["after"]["error"])
            self.notify("The target has read errors; its hash is incomplete.")
        if not hashes["after"].get("sha256"):
            self.deviation(
                "the target could not be hashed; findings carry 64 zeros as evidence_sha256"
            )
        self.event("hashed", which="after", **hashes["after"])

    def _hash_first(self, cand: target_mod.Candidate, key: str) -> dict[str, str]:
        """The target's first hash, kept as ``hashes[key]``; stops if it cannot be read."""
        hashes = self.doc.setdefault("hashes", {})
        if hashes.get(key, {}).get("sha256"):
            return hashes[key]
        hashes[key] = self._hash_drive(
            cand, f"Hashing {cand.path} (SHA-256 and MD5, one read pass)."
        )
        b = hashes[key]
        if not b.get("sha256") or (
            cand.size_bytes > 0 and b.get("bad_bytes", 0) >= cand.size_bytes
        ):
            raise RunAborted(
                f"The target could not be read at all ({hashes[key].get('error')}). "
                "Check the cable and the write blocker, then try again.",
                run_dir=self.run_dir,
            )
        if hashes[key].get("error"):
            self.error(f"hash_{key}", hashes[key]["error"])
            self.deviation(
                "the target could not be read completely; its hash is incomplete. Copy it with "
                "--mode image --imager ddrescue to keep what can be read"
            )
            self.notify(
                "The target has read errors. The run continues, but its hash is incomplete."
            )
        self.event("hashed", which=key, **hashes[key])
        return hashes[key]

    def _hash_after(self, cand: target_mod.Candidate, *, key: str) -> None:
        hashes = self.doc.setdefault("hashes", {})
        hashes[key] = self._hash_drive(cand, f"Hashing {cand.path} again to show nothing changed.")
        self.event("hashed", which=key, **hashes[key])

    def _make_image(self, cand: target_mod.Candidate, before: dict[str, str]) -> str:
        existing = self.doc.get("image", {})
        if existing.get("verified") or (existing.get("image_path") and existing.get("done")):
            return str(existing["image_path"])
        chk = shutil.disk_usage(self.output_root)
        if chk.free < cand.size_bytes:
            raise OutputFull(
                "Copy-first mode needs room for the whole drive and the output drive is too "
                "small. Use a larger output drive or --mode direct.",
                run_dir=self.run_dir,
            )
        size = int(cand.size_bytes or 0)
        self.doing = "copying the drive"
        self.notify(
            f"Copying {cand.path} with {self.cfg.imager}, then checking the copy. Each reads all "
            f"{progress_mod.size_text(size)}: "
            f"{progress_mod.read_time_text(size, estimate.READ_MB_S)} at "
            f"{estimate.READ_MB_S:.0f} MB/s. Progress is shown every 30 seconds."
        )
        tracker = progress_mod.Tracker(
            "Copying the drive", self.notify, self.run_dir / "logs" / "progress.json"
        )
        watch = tracer.ReadWatch(cand.path, lambda n: tracker.update(n, size, "bytes"))

        def checking(msg: str) -> None:
            watch.stop()
            self.notify(msg)
            tracker.restart("Checking the copy")

        try:
            with tracker:
                watch.start()
                try:
                    res = mode.acquire(
                        self.cfg.imager,
                        cand.path,
                        self.run_dir / "image",
                        expected=before,
                        case_id=self.doc["case"]["case_id"],
                        exhibit_id=self.cfg.exhibit_id or cand.name,
                        examiner=self.cfg.examiner,
                        notes=self.cfg.notes,
                        say=checking,
                        check_progress=lambda n: tracker.update(n, size, "bytes"),
                    )
                finally:
                    watch.stop()
        except mode.ModeError as exc:
            raise RunAborted(f"Making the copy failed: {exc}", run_dir=self.run_dir) from exc
        except OSError as exc:
            if _is_full_disk(exc):
                raise OutputFull(self._full_message(), run_dir=self.run_dir) from exc
            raise
        self.doc["image"] = {
            **res.to_dict(),
            "done": True,
            "files_sha256": _files_sha256(Path(res.image_path).parent, res.files),
        }
        for note in res.notes:
            self.deviation(note)
        self.event("imaged", **res.to_dict())
        return res.image_path

    def _open_handle(self, path: str, recorder: ToolRecorder) -> sb.EvidenceHandle:
        old = self.doc.get("handle", {})
        if self.resumed and old.get("loop_device"):
            sb.detach_stale(old["loop_device"], old.get("source", ""))
        raw = fsdetect.image_type(path) == "raw"
        try:
            h = sb.open_evidence(path, raw=raw, sandbox=recorder.sandbox)
        except sb.SandboxError as exc:
            raise RunAborted(f"{exc}. The target was not touched.", run_dir=self.run_dir) from exc
        self.handles.append(h)
        self.doc["handle"] = h.to_dict()
        self.save()
        return h

    def _release_handles(self) -> None:
        while self.handles:
            self.handles.pop().close()

    def _detect(
        self, handle: sb.EvidenceHandle, recorder: ToolRecorder, cand: target_mod.Candidate
    ) -> list[Volume]:
        work = self.run_dir / "modules" / "_fsdetect"

        def tool(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            return recorder.run("fsdetect", argv, workdir=work, **kw)

        size = cand.size_bytes
        if handle.path != cand.path and Path(handle.path).is_file():
            size = Path(handle.path).stat().st_size
        try:
            return fsdetect.detect(handle.path, tool=tool, workdir=work, size_bytes=size)
        except proc.ToolError as exc:
            self.error("fsdetect", str(exc))
            self.deviation("filesystem detection failed; modules that need a filesystem skip")
            return []

    def _unlock(
        self, handle: sb.EvidenceHandle, recorder: ToolRecorder, cand: target_mod.Candidate
    ) -> tuple[sb.EvidenceHandle, list[Volume]]:
        key = Path(self.cfg.bitlocker_key_file) if self.cfg.bitlocker_key_file else None
        out_dir = self.run_dir / "decrypted"
        existing = out_dir / "decrypted.raw"
        if self.resumed and existing.exists() and self.doc.get("bitlocker", {}).get("unlocked"):
            image = existing
        else:
            staged = _stage_key(key, out_dir, recorder.sandbox) if key is not None else None
            self.notify("BitLocker found. Unlocking into a read-only working copy.")

            def tool(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
                return recorder.run("bitlocker", argv, workdir=out_dir, timeout=24 * 3600, **kw)

            try:
                res = fsdetect.unlock(handle.path, staged, out_dir, tool=tool)
            except fsdetect.BitLockerLocked as exc:
                if staged is not None and staged.name == ".startup-key.bek":
                    staged.unlink(missing_ok=True)
                self.doc["bitlocker"] = {"found": True, "unlocked": False, "reason": str(exc)}
                raise RunAborted(str(exc), run_dir=self.run_dir) from exc
            if staged is not None and staged.name == ".startup-key.bek":
                staged.unlink(missing_ok=True)
            image = res.image
            self.doc["bitlocker"] = {
                "found": True,
                "unlocked": True,
                "method": "dissect fve-dd",
                "argv": res.tool_argv,
                "working_copy": image.relative_to(self.run_dir).as_posix(),
                "working_copy_sha256": hashing.sha256_file(image),
            }
            self.deviation("BitLocker: modules analysed a decrypted working copy in decrypted/")
        new = self._open_handle(str(image), recorder)
        self._hand_to_sandbox(new, recorder)
        vols = self._detect(new, recorder, cand)
        return new, vols

    def _module_options(self) -> dict[str, Any]:
        thresholds: dict[str, Any] = {}
        tpath = paths.etc_dir() / "screen-thresholds.json"
        if tpath.exists():
            try:
                thresholds = jsonio.load_json(tpath)
            except (OSError, ValueError) as exc:
                self.error("thresholds", str(exc))
        self.doc["thresholds"] = {
            "path": str(tpath),
            "sha256": hashing.sha256_file(tpath) if tpath.exists() else "",
            "values": thresholds,
        }
        case_sets, _problems = caselist.load_sets()
        self.doc["case_hashsets"] = [c.to_dict() for c in case_sets]
        return {
            "preset": self.cfg.preset,
            "mode": self.cfg.mode,
            "full": self.cfg.preset == "full",
            "carve": self.cfg.carve,
            "carve_pick": list(self.cfg.carve_pick),
            "thresholds": thresholds,
            "output_root": str(self.output_root),
            "purge_exports": self.cfg.purge_exports,
            "case_id": self.doc["case"]["case_id"],
            "memory_only": self.cfg.memory_only,
            "memory_spill": self.cfg.memory_spill,
            "describe_pictures": self.cfg.describe_pictures,
            "video_screening": self.cfg.video_screening,
        }

    def _run_modules(self, tgt: Target, recorder: ToolRecorder) -> None:
        registry = all_modules()
        names = [m.name for m in registry]
        try:
            planned, missing = (
                ([], [])  # task 4K.7: closing a case runs no step
                if self.cfg.close_case
                else presets.modules_for(
                    self.cfg.preset, names, self.cfg.modules, carve=self.cfg.carve != "no"
                )
            )
        except presets.PresetError as exc:
            raise RunAborted(f"{exc}.", run_dir=self.run_dir) from exc
        planned = self._file_list_input(planned, names)
        self.doc["plan"] = {
            "preset": self.cfg.preset,
            "carve": self.cfg.carve,
            "carve_pick": list(self.cfg.carve_pick),
            "planned": planned,
            "not_available": missing,
            "registry": names,
            "load_errors": load_errors(),
            "findings_backend": findings_backend(),
        }
        self.doc["estimate"] = self._estimate(planned, None)
        options = self._module_options()
        shared: dict[str, Any] = {}
        results: dict[str, dict[str, Any]] = {}
        for name in missing:
            results[name] = {
                "name": name,
                "status": "not_available",
                "reason": "this module is not installed on this build",
            }
        by_name = {m.name: m for m in registry}
        for name in planned:
            self._check_escalated()
            mod = by_name[name]
            marker = self.run_dir / "modules" / name / DONE
            if marker.exists():
                rec = jsonio.load_json(marker)
                rec["resumed_from_marker"] = True
                results[name] = rec
                self.event("module_skipped_done", module=name)
                continue
            ok, why = mod.applicable(tgt)
            if not ok:
                rec = self._module_record(mod, ModuleResult("skipped", why), 0, 0.0, "")
                self._write_marker(marker, rec)
                results[name] = rec
                self.event("module_skipped", module=name, reason=why)
                continue
            results[name] = self._run_one(mod, tgt, recorder, options, shared, marker)
            if name == "inventory":
                self._estimate_after_file_list(planned)
            hits = int((results[name].get("counts") or {}).get("case_hash_hits") or 0)
            if hits:  # task 4H.16: say so at once, with the command to stop
                from airlock_ai import escalate  # noqa: PLC0415

                self.notify(
                    f"{hits} file(s) of this run are on a case hash list. To stop and escalate "
                    f"now: {escalate.command(self.run_dir)}"
                )
            self.doc["modules"] = _ordered(results, planned, missing)
            self.doc["tools"] = recorder.records
            self.save()
        self.doc["modules"] = _ordered(results, planned, missing)
        self._collect_models()

    def _estimate(self, planned: list[str], counts: Any) -> dict[str, Any]:
        """Task 4I.11: time and space per step (``forensic_analyze.estimate``)."""
        tgt = self.doc.get("target") or {}
        size = int(tgt.get("size_bytes") or 0)
        if counts is None:
            counts = estimate.earlier_counts(self.output_root, str(tgt.get("serial") or ""), size)
        device = estimate.session_device()
        passes = 4 if self.cfg.mode == "image" else 2 if self.cfg.hash_before else 1
        lines = estimate.plan(
            planned,
            size,
            counts,
            device,
            hash_passes=passes,
            sample=estimate.describe_sample(self.cfg.describe_pictures),
            video_quick=self.cfg.video_screening != "full",
        )
        return estimate.as_record(lines, counts, device)

    def _estimate_after_file_list(self, planned: list[str]) -> None:
        """Content steps estimated again from this run's own file list, said at once."""
        counts = estimate.counts_from_index(self.run_dir)
        if counts is None:
            return
        rest = planned[planned.index("inventory") + 1 :]
        rec = self._estimate(rest, counts)
        self.doc["estimate_after_file_list"] = rec
        titles = {m.name: m.title for m in all_modules()}
        lines = [estimate.Line(**x) for x in rec["steps"]]
        self.notify(
            "The file list is done. Time and space for the rest of the run:\n"
            + estimate.render(lines, titles, counts)
        )

    def _run_one(  # noqa: PLR0917 - private helper of _run_modules
        self,
        mod: Any,
        tgt: Target,
        recorder: ToolRecorder,
        options: dict[str, Any],
        shared: dict[str, Any],
        marker: Path,
    ) -> dict[str, Any]:
        name = mod.name
        part = self.run_dir / "modules" / name / "findings.part.jsonl"
        # A follow-up module adds to the rows of a finished module and must leave them whole.
        appends = bool(getattr(mod, "appends", False))
        kept_bytes = part.stat().st_size if appends and part.is_file() else 0
        skipstep.clear(self.run_dir)  # a request skips only the step that is running
        hint = (
            f" ({skipstep.HINT})" if self.skip_hint and name not in skipstep.NOT_SKIPPABLE else ""
        )
        self.notify(f"Running {mod.title or name} ...{hint}")
        self.doing = f"the step {mod.title or name}"
        started_utc = timeutil.iso()
        t0 = time.monotonic()
        handles = None
        tracker = progress_mod.Tracker(
            mod.title or name, self.notify, self.run_dir / "logs" / "progress.json"
        )
        try:
            handles = build_context(
                run_id=self.run_id,
                module=name,
                target=tgt,
                run_dir=self.run_dir,
                options=options,
                recorder=recorder,
                shared=shared,
                evidence_sha256=tgt.sha256,
                run_log=self.log_path,
                append=appends,
                progress=tracker.update,
            )
            with tracker:
                result = mod.run(handles.ctx)
            if not isinstance(result, ModuleResult):
                result = ModuleResult("failed", "module returned no result")
            handles.writer.close()
            count = int(getattr(handles.writer, "count", 0))
        except Exception as exc:
            if handles is not None:
                # Already failing; the original error is the one reported.
                with contextlib.suppress(Exception):
                    handles.writer.close()
            if _is_full_disk(exc):
                part.unlink(missing_ok=True)
                self.error(name, "output drive full")
                raise OutputFull(self._full_message(), run_dir=self.run_dir) from exc
            result = ModuleResult("failed", f"{type(exc).__name__}: {exc}")
            count = int(getattr(handles.writer, "count", 0)) if handles else 0
        result = self._after_skip_request(mod, result)
        duration = time.monotonic() - t0
        if handles is not None:
            events = self.doc.setdefault("module_events", {})
            events[name] = (
                [*events.get(name, []), *handles.log_events] if appends else (handles.log_events)
            )
        rec = self._module_record(mod, result, count, duration, started_utc)
        if result.status == "failed":
            self.notify(f"Module {name} failed: {result.reason}. The run continues.")
            self.error(name, result.reason)
            if appends and part.is_file():
                os.truncate(part, kept_bytes)
            else:
                part.unlink(missing_ok=True)
            rec["findings"] = 0
        elif not appends:
            self._write_marker(marker, rec)
        self.event("module_finished", module=name, status=result.status, findings=rec["findings"])
        return rec

    def _after_skip_request(self, mod: Any, result: ModuleResult) -> ModuleResult:
        """Task 4I.16: a step the analyst skipped is "skipped", and what it found is kept."""
        name = mod.name
        if skipstep.requested(self.run_dir, name):
            result = ModuleResult("skipped", skipstep.REASON, dict(result.counts))
            self.event("module_skipped_by_analyst", module=name)
        elif (self.run_dir / skipstep.MARKER).exists():
            self.notify(
                f"{mod.title or name} cannot be skipped once it has started: its finds must be "
                "screened before the run ends. Stop the whole run with Ctrl+C instead."
            )
        skipstep.clear(self.run_dir)
        return result

    def _module_record(
        self, mod: Any, result: ModuleResult, count: int, duration: float, started: str
    ) -> dict[str, Any]:
        rec = {
            "name": mod.name,
            "title": mod.title,
            "order": mod.order,
            "status": result.status,
            "reason": result.reason,
            "counts": dict(result.counts),
            "findings": count,
            "started_utc": started,
            "duration_s": round(duration, 3),
        }
        if result.details:
            rec["details"] = dict(result.details)
        return rec

    def _write_marker(self, marker: Path, rec: dict[str, Any]) -> None:
        try:
            jsonio.dump_json(marker, rec)
        except OSError as exc:
            if _is_full_disk(exc):
                raise OutputFull(self._full_message(), run_dir=self.run_dir) from exc
            raise

    def _collect_models(self) -> None:
        models: list[dict[str, Any]] = []
        for name, events in sorted(self.doc.get("module_events", {}).items()):
            for ev in events:
                if ev.get("event") == "model_used":
                    models.append({k: v for k, v in ev.items() if k != "ts"} | {"module": name})
        self.doc["models"] = models

    def _integrity(self) -> None:
        h = self.doc.get("hashes", {})
        before, after = h.get("before", {}), h.get("after", {})
        once = h.get("passes") in (0, 1)  # one hash, or none (4K.3: the anchor's)
        problems: list[str] = []
        if before.get("error") or after.get("error"):
            problems.append("a target hash is incomplete (read errors)")
        elif not once and (
            before.get("sha256") != after.get("sha256") or before.get("md5") != after.get("md5")
        ):
            problems.append("the target's hash changed between before and after")
        wr = self.doc.get("write_requests", {})
        total = 0
        measured = False
        for part in wr.values():
            if isinstance(part, dict) and part.get("write_requests") is not None:
                measured = True
                total += int(part["write_requests"])
        if total:
            problems.append(f"{total} write requests reached the target")
        img = self.doc.get("image")
        if img is not None:
            if not img.get("verified"):
                problems.append("the copy could not be verified against the target's hash")
            after_files = img.get("files_sha256_after")
            if after_files is not None and after_files != img.get("files_sha256"):
                problems.append("the copy's hash changed during analysis")
        self.doc["write_requests_total"] = total if measured else None
        # One hash: there is nothing to compare (null); the write-request count is the check.
        self.doc["hashes"]["match"] = (
            None
            if once
            else (
                not before.get("error")
                and not after.get("error")
                and before.get("sha256") == after.get("sha256")
                and before.get("md5") == after.get("md5")
            )
        )
        self.doc["integrity"] = {"ok": not problems, "problems": problems}
        self.doc["mode_record"] = {
            "mode": self.cfg.mode,
            "imager": self.cfg.imager if self.cfg.mode == "image" else "",
            "warning": mode.DIRECT_WARNING if self.cfg.mode == "direct" else "",
            "limits": mode.DIRECT_LIMITS if self.cfg.mode == "direct" else mode.IMAGE_LIMITS,
        }
        for p in problems:
            self.warn(f"Integrity: {p}.")

    def _fill_hash(self) -> bool:
        """Task 4J.9: put the drive's hash into results written before it was taken, in place,
        instead of writing them again. False when that does not apply or did not work; the
        results are then written again in full."""
        from forensic_analyze import hashfill  # noqa: PLC0415

        rec = self.doc.get("findings") or {}
        sha = str((self.doc.get("hashes", {}).get("after") or {}).get("sha256") or "")
        exports = self.doc.get("exports") or {}
        if (
            rec.get("evidence_sha256") != EVIDENCE_HASH_PENDING
            or not sha
            or sha == EVIDENCE_HASH_PENDING
            or any(e.get("status") != "ok" for e in exports.values())
        ):
            return False
        with self._phase(
            "Filling in the drive's hash",
            "Filling the drive's hash into the results written before it was taken.",
        ) as phase:
            try:
                done = hashfill.fill(self.run_dir, sha, int(rec.get("rows") or 0))
            except (hashfill.FillError, OSError, sqlite3.Error, ValueError) as exc:
                self.event("hash_fill_failed", error=str(exc))
                phase.note(f"Not filled in place ({exc}); writing the results again.")
                return False
            for name, secs in done.seconds.items():
                phase.note(f"{name}: {done.rows:,} rows ({progress_mod.duration_text(secs)}).")
        path = self.run_dir / rec.get("path", "findings.jsonl")
        rec.update(sha256=hashing.sha256_file(path), evidence_sha256=sha, filled_in_place=True)
        rec["state"] = self._results_state()
        self.event("hash_filled", rows=done.rows, seconds=done.seconds)
        return True

    @contextlib.contextmanager
    def _phase(self, title: str, intro: str) -> Iterator[progress_mod.Tracker]:
        """Task 4J.2: a stretch outside the steps says what it does, then each part as it is
        done; the heartbeat speaks when 5 minutes pass with nothing said."""
        self.notify(intro)
        self.doing = title[0].lower() + title[1:]
        tracker = progress_mod.Tracker(title, self.notify, None)
        with tracker:
            yield tracker

    RESULT_FILES = ("findings.jsonl", "findings.csv", "case.sqlite", "findings.bodyfile")

    def _results_state(self) -> dict[str, Any]:
        """Task 4J.10: size and modification time of each step's rows and each results file."""

        def stat(p: Path) -> list[int] | None:
            try:
                st = p.stat()
            except OSError:
                return None
            return [st.st_size, st.st_mtime_ns]

        parts = {
            str(m["name"]): stat(self.run_dir / "modules" / str(m["name"]) / "findings.part.jsonl")
            for m in self.doc.get("modules", [])
        }
        return {"parts": parts, "files": {n: stat(self.run_dir / n) for n in self.RESULT_FILES}}

    def _results_unchanged(self, evidence: str) -> bool:
        """The results written before are still those of these steps, with this hash."""
        rec = self.doc.get("findings") or {}
        exports = self.doc.get("exports") or {}
        return (
            bool(rec.get("state"))
            and rec.get("evidence_sha256") == (evidence or EVIDENCE_HASH_PENDING)
            and bool(exports)
            and all(e.get("status") == "ok" for e in exports.values())
            and all(rec["state"]["files"].get(n) for n in self.RESULT_FILES)
            and rec["state"] == self._results_state()
        )

    def _merge_and_export(self) -> None:
        hashes = self.doc.get("hashes", {})
        evidence = str((hashes.get("before") or hashes.get("after") or {}).get("sha256") or "")
        if self._results_unchanged(evidence):
            self.notify("The results written before the stop are unchanged: not written again.")
            self.event("results_reused")
            return
        with self._phase(
            "Writing the results",
            "Writing the results: the findings file, the CSV, the case database and the "
            "timeline file. On a large run this takes several minutes.",
        ) as phase:
            self._merge_and_export_parts(phase)

    def _merge_and_export_parts(self, phase: progress_mod.Tracker) -> None:
        order = [m["name"] for m in self.doc["modules"] if m.get("status") in ("ok", "skipped")]
        order = sorted(order, key=lambda n: _order_of(self.doc["modules"], n))
        hashes = self.doc.get("hashes", {})
        evidence = str((hashes.get("before") or hashes.get("after") or {}).get("sha256") or "")
        t0 = time.monotonic()
        try:
            from forensic_analyze import findings  # noqa: PLC0415

            path = findings.merge_parts(self.run_dir, order, evidence_sha256=evidence)
            backend = "forensic_analyze.findings.merge_parts"
        except ImportError:
            path = _fallback_merge(self.run_dir, order, evidence)
            backend = "internal-fallback"
            self.deviation("findings package missing: merged with the internal fallback")
        except Exception as exc:
            self.error("merge", f"{type(exc).__name__}: {exc}")
            path = _fallback_merge(self.run_dir, order, evidence)
            backend = "internal-fallback after error"
        self.doc["findings"] = {
            "path": Path(path).name,
            "sha256": hashing.sha256_file(path),
            "rows": _count_lines(Path(path)),
            "merge": backend,
            # Task 4J.9: the hash the rows carry; before the drive is hashed, the placeholder.
            "evidence_sha256": evidence or EVIDENCE_HASH_PENDING,
        }
        phase.note(
            f"{Path(path).name}: {self.doc['findings']['rows']:,} rows "
            f"({progress_mod.duration_text(time.monotonic() - t0)})."
        )
        exports: dict[str, Any] = {}
        for name in ("export_csv", "export_sqlite", "export_bodyfile"):
            try:
                mod = __import__(f"forensic_analyze.{name}", fromlist=["build"])
            except ImportError:
                exports[name] = {"status": "not installed"}
                continue
            t0 = time.monotonic()
            try:
                out = mod.build(self.run_dir)
                exports[name] = {"status": "ok", "path": Path(out).name}
                phase.note(
                    f"{Path(out).name}: {progress_mod.size_text(Path(out).stat().st_size)} "
                    f"({progress_mod.duration_text(time.monotonic() - t0)})."
                )
            except Exception as exc:
                if _is_full_disk(exc):
                    raise OutputFull(self._full_message(), run_dir=self.run_dir) from exc
                exports[name] = {"status": "failed", "error": f"{type(exc).__name__}: {exc}"}
                self.error(name, exports[name]["error"])
        self.doc["exports"] = exports
        self.doc["findings"]["state"] = self._results_state()  # task 4J.10

    # -- carving follow-up (task 4H.7) ---------------------------------------------------------

    def carve_state(self) -> str:
        """What carving this run has: ``none``, ``index`` (a list to pick from) or ``all``."""
        mod = next((m for m in self.doc.get("modules", []) if m.get("name") == "carve"), None)
        if mod is None or mod.get("status") != "ok":
            return "none"
        level = str(mod.get("details", {}).get("level") or "all")
        return "all" if level == "all" else "index"

    def carve_more(self, req: CarveRequest) -> Outcome:
        """Carve a finished run's target, or keep finds its carve index lists; sign again.

        Nothing in the run folder is touched until the run verifies as it stands and the
        target is shown to be the one the run was made from. After that the follow-up is
        recorded in ``run.json`` (``followups``) whatever happens, and the run is re-hashed
        and re-signed with the earlier signed list kept.
        """
        self._lock()
        try:
            return self._carve_more(req)
        finally:
            self._release_handles()
            self._drop_lock()

    def _carve_more(self, req: CarveRequest) -> Outcome:
        state = self.carve_state()
        if any(
            m.get("name") == DESCRIBE_MORE and int(m.get("findings") or 0) > 0
            for m in self.doc.get("modules", [])
        ):
            # Carving rows come before that step's rows, so its finding IDs would change.
            raise RunAborted(
                "Nothing was carved: this run has descriptions made on request, and carving "
                "now would renumber their findings. Carve in a new run of the same case."
            )
        try:
            signing.check_before_resign(
                self.run_dir, self.output_root, lambda _rel: False, force=req.force, tool=TOOL_NAME
            )
        except signing.ResignRefused as exc:
            raise RunAborted(
                f"Nothing was carved: {exc}. Explain the change first "
                "(forensic-analyze --verify RUN_DIR), or use --force (logged)."
            ) from exc
        except (signing.SigningError, OSError) as exc:
            raise RunAborted(
                f"Nothing was carved: the run could not be signed again afterwards ({exc})."
            ) from exc
        image = self.cfg.mode == "image"
        path = str(self.doc.get("image", {}).get("image_path") or "") if image else self.cfg.target
        try:
            cand = target_mod.resolve(path)
            target_mod.require_readonly(cand)
        except target_mod.TargetError as exc:
            raise RunAborted(f"Nothing was carved: {exc}") from exc
        number = len(self.doc.get("followups", [])) + 1
        rec: dict[str, Any] = {
            "number": number,
            "kind": "carve",
            "started_utc": timeutil.iso(),
            "argv": self.inputs.argv,
            "carve_before": state,
            "level": req.level if state == "none" else "chosen",
            "pick": list(req.pick),
            "ids": list(req.ids),
            "forced": req.force,
            "target_check": self._same_target(cand),
            "status": "running",
        }
        # From here on the run folder changes, so the follow-up always ends in a new signature.
        self.doc.setdefault("followups", []).append(rec)
        self.event("followup_start", kind="carve", number=number, level=rec["level"])
        pid_file = self.run_dir / PID_FILE
        pid_file.write_text(f"{os.getpid()}\n", encoding="ascii")
        try:
            self._followup_step(
                cand, rec, lambda tgt, recorder: self._carve_module(tgt, recorder, req, rec)
            )
        except Escalated:
            self.doc["status"] = "escalated"
            self.save()
            raise
        except Exception as exc:
            # Whatever went wrong, what was written is recorded and signed, not left half done.
            rec["status"] = "failed"
            rec["error"] = (
                str(exc) if isinstance(exc, RunAborted) else f"{type(exc).__name__}: {exc}"
            )
            self.error("carve_followup", rec["error"])
        finally:
            pid_file.unlink(missing_ok=True)
        return self._finish_followup(rec, req.force)

    def _same_target(
        self, cand: target_mod.Candidate, nothing: str = "Nothing was carved"
    ) -> dict[str, Any]:
        """Show that ``cand`` is what the run analysed; how it was shown is returned."""
        refused = f"{nothing}: the target attached now is not the one this run was made from"
        img = self.doc.get("image", {})
        if self.cfg.mode == "image":
            now = _files_sha256(Path(cand.path).parent, img.get("files", []))
            if not now or now != img.get("files_sha256"):
                raise RunAborted(f"{refused} (the run's copy of the drive has changed).")
            return {"method": "image_files_sha256", "files": len(now)}
        prev = self.doc.get("target", {})
        if prev.get("size_bytes") != cand.size_bytes or prev.get("serial") != cand.serial:
            raise RunAborted(f"{refused} (size or serial differ). Attach the original drive.")
        sample = prev.get("sample") or {}
        if sample.get("sha256"):
            try:
                now_sample = sample_hash(cand.path, cand.size_bytes)
            except OSError as exc:
                raise RunAborted(f"{nothing}: the target cannot be read ({exc}).") from exc
            if now_sample != sample:
                raise RunAborted(f"{refused} (its first and last MiB differ).")
            return {"method": "serial_size_sample", **now_sample}
        # A run from before the sample was recorded: only the whole hash can show it.
        hashes = self.doc.get("hashes", {})
        recorded = str((hashes.get("before") or hashes.get("after") or {}).get("sha256") or "")
        if not recorded:
            raise RunAborted(f"{nothing}: this run recorded no hash to check the target by.")
        whole = self._hash_drive(
            cand, f"Hashing {cand.path} to check it is the target of this run."
        )
        if whole.get("sha256") != recorded:
            raise RunAborted(f"{refused} (its SHA-256 differs).")
        return {"method": "serial_size_sha256", "sha256": recorded}

    # -- clock correction (task 4J.8) ----------------------------------------------------------

    def clock_correction(
        self, offset_seconds: float, reason: str, *, who: str, force: bool = False
    ) -> Outcome:
        """Record that AIRLOCK's own times for this run are off by ``offset_seconds`` (add it to
        correct them), write the report and the pages again, and sign again with the earlier
        signed list kept. The original times are never changed."""
        self._lock()
        try:
            if self.doc.get("status") != "complete":
                raise RunAborted("Nothing was recorded: only a finished run takes a correction.")
            if not reason.strip():
                raise RunAborted("Nothing was recorded: say how the difference was found.")
            try:
                signing.check_before_resign(
                    self.run_dir, self.output_root, lambda _rel: False, force=force, tool=TOOL_NAME
                )
            except signing.ResignRefused as exc:
                raise RunAborted(
                    f"Nothing was recorded: {exc}. Explain the change first "
                    "(forensic-analyze --verify RUN_DIR)."
                ) from exc
            except (signing.SigningError, OSError) as exc:
                raise RunAborted(
                    f"Nothing was recorded: the run could not be signed again ({exc})."
                ) from exc
            number = len(self.doc.get("followups", [])) + 1
            clock = self.doc.get("clock") or {}

            def shifted(value: Any) -> str:
                try:
                    when = timeutil.parse_iso(str(value))
                except ValueError:
                    return ""
                return timeutil.iso(when + dt.timedelta(seconds=offset_seconds))

            rec: dict[str, Any] = {
                "number": number,
                "kind": "clock_correction",
                "utc": timeutil.iso(),
                "argv": self.inputs.argv,
                "by": who,
                "offset_seconds": offset_seconds,
                "meaning": "add offset_seconds to every time AIRLOCK recorded for this run",
                "reason": reason.strip(),
                "corrected": {
                    "started_utc": shifted(clock.get("started_utc")),
                    "finished_utc": shifted(self.doc.get("finished_utc")),
                },
                "status": "ok",
            }
            self.doc.setdefault("followups", []).append(rec)
            self.save()
            self.event("followup_complete", kind="clock_correction", number=number,
                       offset_seconds=offset_seconds)  # fmt: skip
            self._report()
            self.save()
            sign = signing.resign(
                self.run_dir,
                self.output_root,
                lambda _rel: True,
                force=force,
                tool=TOOL_NAME,
                reason=f"clock correction {number} ({offset_seconds:+.0f} s)",
            )
            if sign.error:
                self.notify(f"Outputs were hashed again but not signed: {sign.error}")
            home = self.results_pages()
        finally:
            self._release_handles()
            self._drop_lock()
        msg = (
            f"Clock correction recorded as follow-up {number}: add {offset_seconds:+.0f} s to "
            f"the times AIRLOCK recorded for run {self.run_id}. The report was written again "
            "and the run signed again, with the earlier signed list kept."
        )
        return Outcome(
            EXIT_OK if not sign.error else EXIT_FATAL, self.run_dir, msg,
            {**self.doc, "home_page": str(home or "")},
        )  # fmt: skip

    # -- open a file (task 4H.14) ------------------------------------------------------------

    def open_file(
        self,
        finding_id: str,
        scratch: Path,
        *,
        who: str,
        force: bool = False,
        view_flagged: bool = False,
    ) -> Outcome:
        """Copy the file behind ``finding_id`` into ``scratch``, checked; record it; sign again.

        Nothing in the run folder is touched until the run verifies as it stands, the file is
        shown to be openable (``opener.check_openable``) and, for a file on the target, the
        target is shown to be the one the run was made from. The opening is then recorded in
        ``run.json`` (``followups``, kind ``open``) whatever happens, and the run is signed again
        with the earlier signed list kept. ``Outcome.doc["opened"]`` is the checked copy, or
        absent when there is none.
        """
        self._lock()
        try:
            return self._open_file(finding_id, scratch, who, force, view_flagged)
        finally:
            self._release_handles()
            self._drop_lock()

    def _open_file(  # noqa: PLR0912, PLR0915 - one follow-up, in order
        self, finding_id: str, scratch: Path, who: str, force: bool, view_flagged: bool
    ) -> Outcome:
        from forensic_analyze import opener  # noqa: PLC0415 - only for this follow-up

        nothing = "Nothing was opened"
        try:
            info = opener.locate(self.run_dir, finding_id)
            kind = str(self.doc.get("authority_ack", {}).get("kind") or "unspecified")
            flagged = info.sensitive_flag == 1
            if flagged and view_flagged and kind != "law_enforcement":
                raise opener.OpenRefused(
                    f"{finding_id} is flagged, and viewing a flagged file on purpose is for "
                    f"law-enforcement sessions only; this run recorded the authority as {kind}"
                )
            opener.check_openable(info, allow_flagged=view_flagged)
        except opener.OpenRefused as exc:
            raise RunAborted(f"{nothing}: {exc}.") from exc
        try:
            signing.check_before_resign(
                self.run_dir, self.output_root, lambda _rel: False, force=force, tool=TOOL_NAME
            )
        except signing.ResignRefused as exc:
            raise RunAborted(
                f"{nothing}: {exc}. Explain the change first (forensic-analyze --verify RUN_DIR)."
            ) from exc
        except (signing.SigningError, OSError) as exc:
            raise RunAborted(f"{nothing}: the run could not be signed again ({exc}).") from exc
        cand = None
        if not info.carved_path:
            image = self.cfg.mode == "image"
            path = (
                str(self.doc.get("image", {}).get("image_path") or "") if image else self.cfg.target
            )
            try:
                cand = target_mod.resolve(path)
                target_mod.require_readonly(cand)
            except target_mod.TargetError as exc:
                raise RunAborted(f"{nothing}: {exc}") from exc
        algo, want = opener.expected_hash(info)
        number = len(self.doc.get("followups", [])) + 1
        rec: dict[str, Any] = {
            "number": number,
            "kind": "open",
            "started_utc": timeutil.iso(),
            "argv": self.inputs.argv,
            "by": who,
            "finding_id": finding_id,
            "flagged": flagged,
            "authority_kind": kind,
            "path": info.path,
            "inode": info.inode or None,
            "carved_path": info.carved_path or None,
            "expected": {algo: want},
            "target_check": (
                {"method": "carved copy in the run folder"}
                if cand is None
                else self._same_target(cand, nothing)
            ),
            "status": "running",
        }
        self.doc.setdefault("followups", []).append(rec)
        self.event("followup_start", kind="open", number=number, finding_id=finding_id)
        copy = scratch / opener.safe_name(info)
        try:
            if cand is None:
                shutil.copyfile(self.run_dir / info.carved_path, copy)
            else:
                self._open_step(cand, info, copy, rec)
            got = hashing.sha256_file(copy) if algo == "sha256" else _md5_file(copy)
            rec["copy"] = {algo: got, "size_bytes": copy.stat().st_size}
            if got != want:
                copy.unlink(missing_ok=True)
                rec["status"] = "hash_mismatch"
                rec["error"] = f"the copy's {algo} is {got}, the run recorded {want}"
            else:
                rec["status"] = "ok"
        except Exception as exc:
            copy.unlink(missing_ok=True)
            rec["status"] = "failed"
            rec["error"] = (
                str(exc) if isinstance(exc, RunAborted) else f"{type(exc).__name__}: {exc}"
            )
            self.error("open_followup", rec["error"])
        rec["finished_utc"] = timeutil.iso()
        self.save()
        self.event("followup_complete", kind="open", number=number, status=rec["status"])
        sign = signing.resign(
            self.run_dir,
            self.output_root,
            lambda _rel: True,
            force=force,
            tool=TOOL_NAME,
            reason=f"open follow-up {number} ({finding_id})",
        )
        if sign.error:
            self.notify(f"Outputs were hashed again but not signed: {sign.error}")
        if rec["status"] == "ok":
            msg = (
                f"{finding_id}: the copy matches the run's {algo}; recorded as follow-up {number}."
            )
            return Outcome(EXIT_OK, self.run_dir, msg, {**self.doc, "opened": str(copy)})
        msg = f"{nothing}: {rec.get('error')}. Recorded as follow-up {number} in run.json."
        return Outcome(EXIT_FATAL, self.run_dir, msg, self.doc)

    def _open_step(
        self, cand: target_mod.Candidate, info: Any, copy: Path, rec: dict[str, Any]
    ) -> None:
        """``icat`` the file out of the target through the read-only handle, writes traced."""
        from forensic_analyze import extract  # noqa: PLC0415

        recorder = ToolRecorder(
            sb.Sandbox(method=self.cfg.sandbox or None, ro_paths=self._ro_paths()), self.log_path
        )
        recorder.records = list(self.doc.get("tools", []))
        trace = None
        if cand.kind == "device":
            trace = tracer.WriteTracer(
                cand.path, blktrace_dir=self.logs / f"blktrace-followup-{rec['number']}"
            )
            trace.start()
        copy_trace = None
        try:
            handle, copy_trace = self._prepare_handle(cand.path, cand.kind, recorder)
            tgt = self._known_target(handle, recorder, cand)
            vols = [v for v in tgt.volumes if v.index == info.volume_index]
            if not vols:
                raise RunAborted(f"volume {info.volume_index} is not on the target any more")
            image = ["-i", "ewf"] if str(tgt.path).lower().endswith((".e01", ".ex01")) else []
            argv = [
                "icat",
                *image,
                "-o",
                str(extract.sector_offset(vols[0])),
                str(tgt.path),
                info.inode,
            ]
            if not re.fullmatch(r"[0-9]+(?:-[0-9]+(?:-[0-9]+)?)?", info.inode):
                raise RunAborted(f"not a metadata address: {info.inode!r}")
            work = self.run_dir / "modules" / "_open"
            work.mkdir(parents=True, exist_ok=True)
            cp = recorder.run(
                "open", argv, workdir=work, stdout_path=copy, devices=recorder.sandbox.devices
            )
            if cp.returncode != 0:
                raise RunAborted(f"icat could not copy {info.inode}: {cp.stderr.strip()[-200:]}")
        finally:
            self._release_handles()
            total = 0
            for key, tr in (("write_requests", trace), ("write_requests_copy", copy_trace)):
                if tr is not None:
                    rec[key] = tr.stop().to_dict()
                    total += int(rec[key].get("write_requests") or 0)
            if total:
                self.warn(
                    f"{total} write requests reached the target in open follow-up {rec['number']}"
                )
            self.doc["tools"] = recorder.records

    def _followup_step(
        self,
        cand: target_mod.Candidate,
        rec: dict[str, Any],
        step: Callable[[Target, ToolRecorder], None],
    ) -> None:
        """Run a follow-up's step on the run's target, with the write trace a run has."""
        recorder = ToolRecorder(
            sb.Sandbox(method=self.cfg.sandbox or None, ro_paths=self._ro_paths()), self.log_path
        )
        recorder.records = list(self.doc.get("tools", []))
        trace = None
        if cand.kind == "device":
            trace = tracer.WriteTracer(
                cand.path, blktrace_dir=self.logs / f"blktrace-followup-{rec['number']}"
            )
            trace.start()
        copy_trace = None
        try:
            handle, copy_trace = self._prepare_handle(cand.path, cand.kind, recorder)
            step(self._known_target(handle, recorder, cand), recorder)
        finally:
            self._release_handles()
            total = 0
            for key, tr in (("write_requests", trace), ("write_requests_copy", copy_trace)):
                if tr is not None:
                    rec[key] = tr.stop().to_dict()
                    total += int(rec[key].get("write_requests") or 0)
            if total:
                text = (
                    f"{total} write requests reached the target in "
                    f"{FOLLOWUP_WORDS[rec['kind']]} follow-up {rec['number']}"
                )
                self.warn(f"Integrity: {text}.")
                integrity = self.doc.setdefault("integrity", {"ok": True, "problems": []})
                integrity["ok"] = False
                integrity["problems"].append(text)
            self.doc["tools"] = recorder.records
            self.doc["tool_versions"] = {**self.doc.get("tool_versions", {}), **recorder.versions()}

    def _known_target(
        self, handle: sb.EvidenceHandle, recorder: ToolRecorder, cand: target_mod.Candidate
    ) -> Target:
        """The target as the run recorded it: same volumes, same evidence id and hash."""
        hashes = self.doc.get("hashes", {})
        first = hashes.get("before") or hashes.get("after") or {}
        volumes = self.doc.get("volumes")
        evidence = str(self.doc.get("target", {}).get("evidence_id") or "")
        tgt = self._build_target(handle, recorder, cand, first, cand.kind)
        if evidence:
            self.doc["target"]["evidence_id"] = evidence
            tgt = replace(tgt, evidence_id=evidence)
        if volumes is not None and _same_volumes(self.doc["volumes"], volumes) is False:
            self.doc["volumes"] = volumes
            raise RunAborted(
                "The volumes found on the target now are not the ones this run recorded.",
                run_dir=self.run_dir,
            )
        return tgt

    def _carve_module(
        self, tgt: Target, recorder: ToolRecorder, req: CarveRequest, rec: dict[str, Any]
    ) -> None:
        from forensic_analyze.modules import carve  # noqa: PLC0415

        first = rec["carve_before"] == "none"
        self.cfg.carve = rec["level"]
        self.cfg.carve_pick = list(req.pick)
        # The run's own record of thresholds and case lists stays; the follow-up gets its own.
        own = {k: self.doc.get(k) for k in ("thresholds", "case_hashsets")}
        options = {**self._module_options(), "carve_ids": list(req.ids)}
        for key, value in own.items():
            rec[key] = self.doc.get(key)
            self.doc[key] = value
        mod = carve.MODULE if first else carve.MORE
        got = self._run_one(
            mod, tgt, recorder, options, {}, self.run_dir / "modules" / "carve" / DONE
        )
        rec["module"] = got
        mods = self.doc.setdefault("modules", [])
        old = next((m for m in mods if m.get("name") == "carve"), None)
        if first:
            self.doc["modules"] = sorted(
                [*(m for m in mods if m is not old), got], key=lambda m: int(m.get("order", 1000))
            )
        elif old is not None:
            old["findings"] = int(old.get("findings", 0)) + int(got.get("findings", 0))
        self._collect_models()
        if got["status"] != "ok":
            raise RunAborted(f"carving: {got.get('reason') or got['status']}", run_dir=self.run_dir)
        rec["status"] = "ok"

    # -- describe-more follow-up (task 4M.7) ---------------------------------------------------

    def describe_more(self, req: DescribeRequest) -> Outcome:
        """Describe cleared pictures a finished run's picture step left out; sign again.

        As with carving, nothing in the run folder is touched until the run verifies as it
        stands, there is something to describe, and the target is shown to be the one the run
        was made from. The follow-up is then recorded in ``run.json`` (``followups``) whatever
        happens, its rows come after every row the run has (step ``describe_more``, order
        120), and the run is hashed and signed again with the earlier signed list kept.
        """
        self._lock()
        try:
            return self._describe_more(req)
        finally:
            self._release_handles()
            self._drop_lock()

    def _describe_more(self, req: DescribeRequest) -> Outcome:
        videos = req.what == "videos"
        nothing = "Nothing was screened" if videos else "Nothing was described"
        kind = "video" if videos else "describe"
        if req.count is not None and req.count < 1:
            raise RunAborted(f"{nothing}: the number of {req.what} must be 1 or more.")
        base = "video" if videos else "images"
        step = next((m for m in self.doc.get("modules", []) if m.get("name") == base), None)
        if step is None or step.get("status") != "ok":
            raise RunAborted(
                f"{nothing}: the {'video' if videos else 'picture'} step of this run did not "
                "finish."
            )
        try:
            signing.check_before_resign(
                self.run_dir, self.output_root, lambda _rel: False, force=req.force, tool=TOOL_NAME
            )
        except signing.ResignRefused as exc:
            raise RunAborted(
                f"{nothing}: {exc}. Explain the change first "
                "(forensic-analyze --verify RUN_DIR), or use --force (logged)."
            ) from exc
        except (signing.SigningError, OSError) as exc:
            raise RunAborted(
                f"{nothing}: the run could not be signed again afterwards ({exc})."
            ) from exc
        waiting = len(_waiting(self.run_dir, req.what, req.folder))
        if not waiting:
            where = "in that folder " if req.folder else ""
            raise RunAborted(
                f"{nothing}: no sampled video {where}of this run is waiting for its whole-video "
                "screening."
                if videos
                else f"{nothing}: no cleared picture {where}of this run is waiting for a "
                "description."
            )
        image = self.cfg.mode == "image"
        path = str(self.doc.get("image", {}).get("image_path") or "") if image else self.cfg.target
        try:
            cand = target_mod.resolve(path)
            target_mod.require_readonly(cand)
        except target_mod.TargetError as exc:
            raise RunAborted(f"{nothing}: {exc}") from exc
        number = len(self.doc.get("followups", [])) + 1
        rec: dict[str, Any] = {
            "number": number,
            "kind": kind,
            "started_utc": timeutil.iso(),
            "argv": self.inputs.argv,
            "count": req.count,
            "folder": req.folder,
            "waiting": waiting,
            "forced": req.force,
            "target_check": self._same_target(cand, nothing),
            "status": "running",
        }
        # From here on the run folder changes, so the follow-up always ends in a new signature.
        self.doc.setdefault("followups", []).append(rec)
        self.event("followup_start", kind=kind, number=number, waiting=waiting)
        pid_file = self.run_dir / PID_FILE
        pid_file.write_text(f"{os.getpid()}\n", encoding="ascii")
        try:
            self._followup_step(
                cand, rec, lambda tgt, recorder: self._describe_module(tgt, recorder, req, rec)
            )
        except Escalated:
            self.doc["status"] = "escalated"
            self.save()
            raise
        except Exception as exc:
            # Whatever went wrong, what was written is recorded and signed, not left half done.
            rec["status"] = "failed"
            rec["error"] = (
                str(exc) if isinstance(exc, RunAborted) else f"{type(exc).__name__}: {exc}"
            )
            self.error(f"{kind}_followup", rec["error"])
        finally:
            pid_file.unlink(missing_ok=True)
        return self._finish_followup(rec, req.force)

    def _describe_module(
        self, tgt: Target, recorder: ToolRecorder, req: DescribeRequest, rec: dict[str, Any]
    ) -> None:
        from forensic_analyze.modules import images, video  # noqa: PLC0415

        videos = req.what == "videos"
        # The run's own record of thresholds and case lists stays; the follow-up gets its own.
        own = {k: self.doc.get(k) for k in ("thresholds", "case_hashsets")}
        options = {
            **self._module_options(),
            "video_more" if videos else "describe_more": {"count": req.count, "folder": req.folder},
        }
        for key, value in own.items():
            rec[key] = self.doc.get(key)
            self.doc[key] = value
        got = self._run_one(
            video.MORE if videos else images.MORE,
            tgt,
            recorder,
            options,
            {},
            self.run_dir / "modules" / DESCRIBE_MORE / DONE,
        )
        # Counted from the rows the run now has: cleared pictures still without a description,
        # or sampled videos still without their whole-video screening.
        rec["left"] = len(_waiting(self.run_dir, req.what))
        left_key = "videos_left" if videos else "left"
        got["details"] = {**got.get("details", {}), left_key: rec["left"]}
        rec["module"] = dict(got)
        mods = self.doc.setdefault("modules", [])
        old = next((m for m in mods if m.get("name") == DESCRIBE_MORE), None)
        if old is None or old.get("status") == "failed":
            self.doc["modules"] = sorted(
                [*(m for m in mods if m is not old), got], key=lambda m: int(m.get("order", 1000))
            )
        elif got["status"] != "failed":
            # The step's record is the sum of its follow-ups; each one is whole in ``followups``.
            old["findings"] = int(old.get("findings", 0)) + int(got.get("findings", 0))
            counts = Counter(old.get("counts", {}))
            counts.update(got.get("counts", {}))
            old["counts"] = dict(sorted(counts.items()))
            old["duration_s"] = round(float(old.get("duration_s", 0)) + got["duration_s"], 3)
            old["details"] = {**old.get("details", {}), **got["details"]}
        else:
            old["details"] = {**old.get("details", {}), left_key: rec["left"]}
        self._collect_models()
        if got["status"] == "failed":
            raise RunAborted(
                f"{'video screening' if videos else 'descriptions'}: "
                f"{got.get('reason') or got['status']}",
                run_dir=self.run_dir,
            )
        # A step the analyst skipped part-way keeps the descriptions it made (task 4I.16).
        rec["stopped_early"] = got["status"] == "skipped"
        rec["status"] = "ok"

    def _finish_followup(self, rec: dict[str, Any], force: bool) -> Outcome:
        rec["finished_utc"] = timeutil.iso()
        self._merge_and_export()
        self._summary()
        self.save()
        self._report()
        if self.cfg.purge_exports:
            res = cleanup.purge_exports(self.run_dir)
            rec["purge"] = res.to_dict()
            self.event("purged_exports", **res.to_dict())
        self.save()
        kind = str(rec["kind"])
        words = FOLLOWUP_WORDS[kind]
        self.event("followup_complete", kind=kind, number=rec["number"], status=rec["status"])
        sign = signing.resign(
            self.run_dir,
            self.output_root,
            lambda _rel: True,
            force=force,
            tool=TOOL_NAME,
            reason=f"{words} follow-up {rec['number']}",
        )
        if sign.error:
            self.notify(f"Outputs were hashed again but not signed: {sign.error}")
        self.results_pages()  # task 4J.4: the pages show the follow-up too
        ok = rec["status"] == "ok" and not sign.error
        name = words.capitalize()
        msg = (
            f"{name} follow-up to run {self.run_id} complete; the run was signed again and "
            f"the earlier signed list kept. {_followup_said(rec)}Results: {self.run_dir}"
            if ok
            else f"{name} follow-up to run {self.run_id} did not finish cleanly "
            f"({rec.get('error') or sign.error}). It is recorded in run.json in {self.run_dir}."
        )
        return Outcome(EXIT_OK if ok else EXIT_FATAL, self.run_dir, msg, self.doc)

    def _summary(self) -> None:
        mods = self.doc["modules"]
        failed = [m for m in mods if m["status"] == "failed"]
        skipped = [m for m in mods if m["status"] in ("skipped", "not_available")]
        ok = [m for m in mods if m["status"] == "ok"]
        self.doc["summary"] = {
            "first": "failures and skipped modules are listed before results",
            "modules": [
                {
                    "name": m["name"],
                    "status": m["status"],
                    "reason": m.get("reason", ""),
                    "findings": m.get("findings", 0),
                    "counts": m.get("counts", {}),
                }
                for m in [*failed, *skipped, *ok]
            ],
            "failed": [m["name"] for m in failed],
            "skipped": [m["name"] for m in skipped],
            "findings_per_module": {m["name"]: m.get("findings", 0) for m in mods},
            "findings_total": self.doc.get("findings", {}).get("rows", 0),
            "integrity_ok": self.doc["integrity"]["ok"],
            "write_requests_total": self.doc.get("write_requests_total"),
        }

    def _report(self) -> None:
        exe = shutil.which("evidence-report")
        if not exe:
            self.doc["report"] = {"status": "not installed"}
            self.save()
            return
        with self._phase(
            "Writing the report",
            "Writing the report. Where the local model drafts the summary this takes several "
            "minutes.",
        ) as phase:
            t0 = time.monotonic()
            res = proc.run([exe, str(self.run_dir)], check=False, timeout=6 * 3600)
            phase.note(f"Report done ({progress_mod.duration_text(time.monotonic() - t0)}).")
        self.doc["report"] = {
            "status": "ok" if res.returncode == 0 else "failed",
            "command_line": res.command_line,
            "returncode": res.returncode,
            "error": "" if res.returncode == 0 else res.stderr.strip()[-300:],
        }
        if res.returncode != 0:
            self.error("report", self.doc["report"]["error"])
            self.notify("The report could not be written; findings and CSV are complete.")
        self.save()

    def _case_report(self) -> None:
        """Task 4K.6: the case report over every run of the case, beside the case page (it
        removes an older one when the case has fewer than two runs to lay together)."""
        exe = shutil.which("evidence-report")
        if not exe:
            return
        with self._phase(
            "Writing the case report",
            "Writing the case report from every run of the case. Each run's own drafts are "
            "reused; only the case's conclusions are drafted, which with the local model takes "
            "a few minutes.",
        ) as phase:
            t0 = time.monotonic()
            try:
                res = proc.run([exe, "--case", str(self.run_dir.parent)], check=False,
                               timeout=2 * 3600)  # fmt: skip
                error = "" if res.returncode == 0 else res.stderr.strip()[-300:]
            except proc.ToolError as exc:
                error = str(exc)
            phase.note(f"Done ({progress_mod.duration_text(time.monotonic() - t0)}).")
        if error:
            self.notify("The case report could not be written; each run's own report is "
                        "complete.")  # fmt: skip
            self.session_event("case_report_failed", error=error)

    def _signing_plan(self) -> dict[str, Any]:
        try:
            _key, pub = signing.ensure_key(self.output_root)
            fp = hashing.sha256_file(pub)
        except (proc.ToolError, OSError) as exc:
            return {"status": "unavailable", "error": str(exc)}
        return {
            "status": "signed after this file was written",
            "key": str(signing.key_dir(self.output_root) / "key.pem"),
            "public_key_sha256": fp,
            "algorithm": "Ed25519 (openssl pkeyutl -rawin)",
            "list": signing.LIST_NAME,
            "signature": signing.SIG_NAME,
        }


def _stage_key(key: Path, out_dir: Path, box: sb.Sandbox) -> Path:
    """Recovery passwords are read here; a .BEK file is copied where the parser can read it."""
    if not key.is_file():
        return key
    try:
        text = key.read_text(encoding="ascii").strip()
    except (UnicodeDecodeError, OSError):
        text = ""
    if fsdetect.RECOVERY_RE.match(text):
        return key
    box.prepare_writable(out_dir)
    staged = out_dir / ".startup-key.bek"
    shutil.copyfile(key, staged)
    os.chmod(staged, 0o444)
    return staged


def _files_sha256(folder: Path, names: list[str]) -> dict[str, str]:
    """SHA-256 of each copy file (E01 segments, or the raw copy and its map)."""
    out: dict[str, str] = {}
    for name in sorted(names):
        p = folder / name
        out[name] = hashing.sha256_file(p) if p.exists() else "missing"
    return out


def _clock_fields(data: dict[str, Any]) -> dict[str, Any]:
    allowed = case_mod.ClockRecord.__dataclass_fields__
    return {k: v for k, v in data.items() if k in allowed}


Reader = Callable[[int, int], bytes]
SECTOR = 512
SECTOR_RETRY_LIMIT = 64 * 1024 * 1024


def hash_tolerant(
    path: Path,
    *,
    reader: Reader | None = None,
    size: int | None = None,
    progress: Callable[[int], None] | None = None,
) -> dict[str, Any]:
    """SHA-256 and MD5 that keep going past read errors.

    Unreadable 512-byte sectors are hashed as zeros (the same bytes a ddrescue copy holds) and
    listed in ``bad_ranges``; ``complete`` is False when any were found. Opened read-only.
    """
    fd = -1
    if reader is None:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
        size = os.lseek(fd, 0, os.SEEK_END)

        def reader(offset: int, length: int) -> bytes:
            return os.pread(fd, length, offset)

    total = int(size or 0)
    sha, md5 = hashlib.sha256(), hashlib.md5()  # noqa: S324 - MD5 is a forensic convention here
    bad: list[list[int]] = []
    offset = 0
    try:
        while offset < total:
            want = min(hashing.BLOCK, total - offset)
            try:
                chunk = reader(offset, want)
            except OSError:
                if sum(b - a for a, b in bad) < SECTOR_RETRY_LIMIT:
                    chunk = _read_sectors(reader, offset, want, bad)
                else:  # a dying drive: stop retrying sector by sector (ddrescue does it better)
                    chunk = b"\0" * want
                    _add_bad(bad, offset, want)
            if not chunk:
                break
            sha.update(chunk)
            md5.update(chunk)
            offset += len(chunk)
            if progress is not None:
                progress(offset)
    finally:
        if fd >= 0:
            os.close(fd)
    return {
        "sha256": sha.hexdigest(),
        "md5": md5.hexdigest(),
        "complete": not bad,
        "bad_ranges": bad,
        "bad_bytes": sum(b - a for a, b in bad),
        "bytes_read": offset,
        "unreadable_as": "zeros",
    }


def _add_bad(bad: list[list[int]], pos: int, n: int) -> None:
    if bad and bad[-1][1] == pos:
        bad[-1][1] = pos + n
    else:
        bad.append([pos, pos + n])


def _read_sectors(reader: Reader, offset: int, length: int, bad: list[list[int]]) -> bytes:
    out = bytearray()
    pos = offset
    while pos < offset + length:
        n = min(SECTOR, offset + length - pos)
        try:
            data = reader(pos, n)
        except OSError:
            data = b"\0" * n
            _add_bad(bad, pos, n)
        if not data:
            break
        out += data
        pos += len(data)
    return bytes(out)


def _hash_or_error(path: Path, *, progress: Callable[[int], None] | None = None) -> dict[str, Any]:
    started = timeutil.iso()
    t0 = time.monotonic()
    try:
        digests: dict[str, Any] = dict(hashing.hash_file(path, progress=progress))
        digests["complete"] = True
    except OSError as exc:
        first = f"{exc.strerror or exc} (errno {exc.errno})"
        try:
            digests = hash_tolerant(path, progress=progress)
        except OSError as exc2:
            return {
                "error": f"{exc2.strerror or exc2} (errno {exc2.errno})",
                "started_utc": started,
                "duration_s": round(time.monotonic() - t0, 3),
            }
        digests["error"] = f"read errors: {first}; {digests['bad_bytes']} bytes unreadable"
    return {
        **digests,
        "started_utc": started,
        "finished_utc": timeutil.iso(),
        "duration_s": round(time.monotonic() - t0, 3),
    }


def _ordered(
    results: dict[str, dict[str, Any]], planned: list[str], missing: list[str]
) -> list[dict[str, Any]]:
    out = [results[n] for n in planned if n in results]
    out += [results[n] for n in missing if n in results]
    return out


def _waiting(run_dir: Path, what: str, folder: str = "") -> list[Any]:
    """What a finished run still has waiting for an on-request follow-up of this kind."""
    from forensic_analyze.modules import images, video  # noqa: PLC0415

    if what == "videos":
        return video.sampled_left(run_dir, folder)
    return images.undescribed(run_dir, folder)


def _followup_said(rec: dict[str, Any]) -> str:
    """What a finished on-request follow-up did, for its closing message."""
    counts = (rec.get("module") or {}).get("counts", {})
    early = " It was stopped early." if rec.get("stopped_early") else ""
    if rec.get("kind") == "video":
        return (
            f"{int(counts.get('videos_files', 0)):,} videos were screened over their whole "
            f"length ({int(counts.get('videos_cleared', 0)):,} cleared, "
            f"{int(counts.get('videos_flagged', 0)):,} flagged, "
            f"{int(counts.get('videos_not_screened', 0)):,} not screened); "
            f"{int(rec.get('left', 0)):,} sampled videos are still waiting.{early} "
        )
    if rec.get("kind") != "describe":
        return ""
    return (
        f"{int(counts.get('described', 0)):,} pictures were described; "
        f"{int(rec.get('left', 0)):,} cleared pictures still have no description.{early} "
    )


def _order_of(mods: list[dict[str, Any]], name: str) -> int:
    for m in mods:
        if m["name"] == name:
            return int(m.get("order", 1000))
    return 1000


def _count_lines(path: Path) -> int:
    with open(path, "rb") as fh:
        return sum(1 for _ in fh)


def _fallback_merge(run_dir: Path, order: list[str], evidence_sha256: str = "") -> Path:
    """Concatenate parts in module order and number them F-000001.. (sorted keys)."""
    out = run_dir / "findings.jsonl"
    n = 0
    tmp = run_dir / ".findings.jsonl.tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
        for name in order:
            part = run_dir / "modules" / name / "findings.part.jsonl"
            if not part.exists():
                continue
            with open(part, encoding="utf-8") as src:
                for line in src:
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    n += 1
                    row["finding_id"] = f"F-{n:06d}"
                    if evidence_sha256 and row.get("evidence_sha256") == EVIDENCE_HASH_PENDING:
                        row["evidence_sha256"] = evidence_sha256
                    fh.write(jsonio.dumps_line(row) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    tmp.replace(out)
    return out


def _md5_file(path: Path) -> str:
    h = hashlib.md5()  # noqa: S324 - matches the run's recorded MD5, not a security use
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
