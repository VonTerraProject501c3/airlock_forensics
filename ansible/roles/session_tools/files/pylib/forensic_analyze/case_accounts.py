"""Accounts across the runs of a case (task 4I.25).

A storage drive records which account SID owns each file, but not the account's name: that is in
the SAM of the computer the account belongs to. When that computer's system drive is examined in
the same case (``<output>/cases/<case_id>/``), its ``account`` and ``computer_identity`` rows name
the SID. ``build`` reads this run's findings and every other run of the case whose signed list
verifies for ``findings.jsonl`` (``signing.verify_files``; a run that does not verify is listed
with the reason and not used, fail closed), and returns:

* ``accounts``: one entry per account SID seen in the case (as a file owner, an account record or
  a clue), with its computer part (``S-1-5-21-a-b-c`` of ``S-1-5-21-a-b-c-RID``), the computer
  name where a run records it, the account name and every run that named it, the files it owns in
  each run, and a status: ``named`` (one name), ``names_differ`` (runs record different names:
  both are listed, neither is chosen), ``not_named`` or ``built_in``;
* ``runs``: every run of the case, used or not, and why;
* ``clues``: the ``account_clue`` rows of every run used, as recorded text with their source.

* ``devices`` (task 4I.26): every USB storage device a computer in the case recorded
  (``usb_device`` rows), with that computer's name, its times, the accounts whose Explorer saw
  its volume (``account_mountpoint`` rows tied to it through ``MountedDevices``), and every run
  of the case whose drive reports the same serial number (``run.json`` ``target.serial``);
* ``volume_links``: each volume serial number a run recorded (``volume_identity``) that shortcut
  files in another run point to (``lnk_file`` rows), with the count.

A name comes only from an ``account`` row (the evidence's own account records); a clue is never
turned into a name. A device match says the serial numbers are the same, nothing more: some
devices report a serial that is not unique. The result depends only on the findings it reads,
which ``export_sqlite`` records in ``export_info`` (run ID and ``findings.jsonl`` SHA-256 of each
run used); another run is read only when its ``findings.jsonl`` and ``run.json`` verify.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from airlock_common import hashing, jsonio
from forensic_analyze import accounts, findings, signing

RUN_JSON = "run.json"
KINDS = frozenset(
    {
        "account",
        "computer_identity",
        "owner_sid_summary",
        "account_clue",
        "usb_device",
        "account_mountpoint",
        "volume_identity",
        "lnk_file",
    }
)
_LNK_SERIAL = re.compile(r"volume serial: ([0-9A-Fa-f]{8})")
_DOMAIN_SID = re.compile(r"^(S-1-5-21-[0-9]+-[0-9]+-[0-9]+)-([0-9]+)$")
_RUN_ID = re.compile(r"^R-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")
_OWNED = re.compile(r" owns ([0-9]+) files")


def computer_part(sid: str) -> str:
    """``S-1-5-21-a-b-c`` for an account SID of a computer or domain; "" for any other SID."""
    m = _DOMAIN_SID.match(sid)
    return m.group(1) if m else ""


@dataclass
class Named:
    name: str
    run_id: str
    evidence_id: str
    finding_id: str


@dataclass
class Entry:
    sid: str
    names: list[Named] = field(default_factory=list)
    owns: dict[tuple[str, str], int] = field(default_factory=dict)  # (run, evidence) -> files
    runs: set[str] = field(default_factory=set)


def _rows(path: Path) -> list[dict[str, Any]]:
    out = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if '"artifact_type"' not in line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict) and row.get("artifact_type") in KINDS:
                out.append(row)
    return out


def other_runs(run_dir: Path) -> list[tuple[Path, str]]:
    """``(run folder, problem)`` for every other run of the case; problem "" means usable."""
    out = []
    for d in sorted(run_dir.resolve().parent.iterdir()):
        if d == run_dir.resolve() or not d.is_dir() or not _RUN_ID.match(d.name):
            continue
        if not (d / findings.FINDINGS_NAME).is_file():
            out.append((d, "no findings.jsonl (the run did not finish)"))
            continue
        try:
            problems = signing.verify_files(d, [findings.FINDINGS_NAME, RUN_JSON])
        except (OSError, ValueError) as exc:
            problems = [str(exc)]
        out.append((d, "; ".join(problems)))
    return out


def _owned(row: dict[str, Any]) -> int:
    m = _OWNED.search(str(row.get("message") or ""))
    return int(m.group(1)) if m else 0


class _Collector:
    """Account, computer and clue rows of the runs used, gathered by SID."""

    def __init__(self) -> None:
        self.entries: dict[str, Entry] = {}
        self.computers: dict[str, dict[str, set[str]]] = {}  # computer SID -> name -> runs
        self.clues: list[dict[str, Any]] = []
        self.evidence: dict[str, set[str]] = {}
        self.usb: list[dict[str, Any]] = []
        self.seen_by: dict[tuple[str, str], set[tuple[str, str]]] = {}  # (run, serial) -> SIDs
        self.volumes: list[dict[str, Any]] = []
        self.shortcuts: dict[tuple[str, str], int] = {}  # (run, volume serial) -> shortcuts

    def entry(self, sid: str, run_id: str) -> Entry:
        e = self.entries.setdefault(sid, Entry(sid))
        e.runs.add(run_id)
        return e

    def add(self, run_id: str, row: dict[str, Any]) -> None:
        sid = str(row.get("owner_sid") or "")
        ev = str(row.get("evidence_id") or "")
        self.evidence.setdefault(run_id, set()).add(ev)
        kind = row["artifact_type"]
        if kind == "computer_identity" and sid:
            names = self.computers.setdefault(sid, {})
            if row.get("label"):
                names.setdefault(str(row["label"]), set()).add(run_id)
        elif kind == "account" and sid:
            e = self.entry(sid, run_id)
            if row.get("label"):
                e.names.append(Named(str(row["label"]), run_id, ev, str(row.get("finding_id", ""))))
        elif kind == "owner_sid_summary" and sid:
            e = self.entry(sid, run_id)
            e.owns[(run_id, ev)] = e.owns.get((run_id, ev), 0) + _owned(row)
        elif kind == "account_clue":
            self.add_clue(run_id, ev, sid, row)
        else:
            self.add_device(run_id, ev, sid, row)

    def add_device(self, run_id: str, ev: str, sid: str, row: dict[str, Any]) -> None:
        kind = row["artifact_type"]
        text = str(row.get("text") or "")
        if kind == "lnk_file":
            m = _LNK_SERIAL.search(text)
            if m:
                key = (run_id, m.group(1).upper())
                self.shortcuts[key] = self.shortcuts.get(key, 0) + 1
            return
        try:
            doc = json.loads(text) if text.startswith("{") else {}
        except ValueError:
            doc = {}
        if kind == "usb_device" and row.get("label"):
            self.usb.append(
                {
                    "run_id": run_id,
                    "evidence_id": ev,
                    "finding_id": str(row.get("finding_id") or ""),
                    "serial": str(row["label"]),
                    "device": str(doc.get("friendly_name") or doc.get("device_class") or ""),
                    "times": doc.get("times") if isinstance(doc.get("times"), dict) else {},
                }
            )
        elif kind == "account_mountpoint" and doc.get("usb_serial") and sid:
            key = (run_id, str(doc["usb_serial"]).casefold())
            self.seen_by.setdefault(key, set()).add((sid, str(row.get("label") or "")))
        elif kind == "volume_identity" and row.get("label"):
            self.volumes.append(
                {
                    "run_id": run_id,
                    "evidence_id": ev,
                    "finding_id": str(row.get("finding_id") or ""),
                    "volume_serial": str(row["label"]).upper(),
                    "volume": str(row.get("inode_ref") or "").split(":")[0],
                }
            )

    def add_clue(self, run_id: str, ev: str, sid: str, row: dict[str, Any]) -> None:
        doc = accounts.clue_of(row)
        if doc is None:
            return
        value = str(doc["value"])
        self.clues.append(
            {
                "run_id": run_id,
                "evidence_id": ev,
                "finding_id": str(row.get("finding_id") or ""),
                "clue": doc["clue"],
                "value": value,
                "count": int(doc.get("count") or 1),
                "owner_sid": sid,
                "path": str(row.get("path") or ""),
                "source_record": str(row.get("source_record") or ""),
            }
        )
        for s in (sid, value if doc["clue"] == "recycle_bin_folder" else ""):
            if s.startswith("S-1-"):
                self.entry(s, run_id)

    def account(self, sid: str, this_id: str) -> dict[str, Any]:
        e = self.entries[sid]
        comp = computer_part(sid)
        comp_names = sorted(self.computers.get(comp, {}))
        distinct = sorted({n.name for n in e.names})
        if distinct:
            status = "named" if len(distinct) == 1 else "names_differ"
        else:
            status = "not_named" if comp else "built_in"
        return {
            "sid": sid,
            "description": _describe(sid),
            "computer_sid": comp,
            "computer_names": comp_names,
            "computer_named_by": sorted({r for n in comp_names for r in self.computers[comp][n]}),
            "names": distinct,
            "named_by": [
                {
                    "name": n.name,
                    "run_id": n.run_id,
                    "evidence_id": n.evidence_id,
                    "finding_id": n.finding_id,
                    "this_run": n.run_id == this_id,
                }
                for n in sorted(e.names, key=lambda n: (n.run_id != this_id, n.run_id))
            ],
            "owns": [
                {"run_id": r, "evidence_id": ev, "files": c, "this_run": r == this_id}
                for (r, ev), c in sorted(e.owns.items())
            ],
            "runs": sorted(e.runs),
            "status": status,
        }


def build(run_dir: str | Path) -> dict[str, Any]:
    """The case-level account table for ``run_dir`` (see the module docstring)."""
    run = Path(run_dir)
    this_id = run.name
    runs: list[dict[str, Any]] = [
        {"run_id": this_id, "this_run": True, "used": True, "reason": "", "path": run}
    ]
    for d, problem in other_runs(run):
        reason = f"not used: {problem}" if problem else ""
        runs.append(
            {"run_id": d.name, "this_run": False, "used": not problem, "reason": reason, "path": d}
        )
    got = _Collector()
    for rec in runs:
        folder = rec.pop("path")
        path = folder / findings.FINDINGS_NAME
        rec["findings_sha256"] = ""
        rec["drive_serial"] = ""
        if rec["used"] and path.is_file():
            rec["findings_sha256"] = hashing.sha256_file(path)
            for row in _rows(path):
                got.add(rec["run_id"], row)
            rec["drive_serial"] = _drive_serial(folder)
    for rec in runs:
        rec["evidence_ids"] = sorted(got.evidence.get(rec["run_id"], set()) - {""})
    out_accounts = [got.account(sid, this_id) for sid in sorted(got.entries, key=_sid_key)]
    clues = sorted(
        got.clues, key=lambda c: (c["run_id"] != this_id, c["run_id"], c["clue"], c["value"])
    )
    return {
        "run_id": this_id,
        "accounts": out_accounts,
        "runs": runs,
        "clues": clues,
        "devices": _devices(got, runs),
        "volume_links": _volume_links(got),
        "summary": dict(sorted(Counter(a["status"] for a in out_accounts).items())),
    }


def _drive_serial(run_dir: Path) -> str:
    """The serial number the examined drive reported (``run.json`` ``target.serial``)."""
    try:
        doc = jsonio.load_json(run_dir / RUN_JSON)
    except (OSError, ValueError):
        return ""
    target = doc.get("target") if isinstance(doc, dict) else None
    return str(target.get("serial") or "").strip() if isinstance(target, dict) else ""


def _computers_of(got: _Collector, run_id: str) -> list[str]:
    return sorted(
        {n for names in got.computers.values() for n, rs in names.items() if run_id in rs}
    )


def _devices(got: _Collector, runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    drives: dict[str, list[str]] = {}
    for r in runs:
        if r["used"] and r["drive_serial"]:
            drives.setdefault(r["drive_serial"].casefold(), []).append(r["run_id"])
    out = []
    for d in sorted(got.usb, key=lambda d: (d["run_id"], d["serial"])):
        seen = sorted(got.seen_by.get((d["run_id"], d["serial"].casefold()), set()))
        out.append(
            {
                **d,
                "computer_names": _computers_of(got, d["run_id"]),
                "accounts": [{"sid": s, "name": n} for s, n in seen],
                "same_serial_runs": [
                    r for r in drives.get(d["serial"].casefold(), []) if r != d["run_id"]
                ],
            }
        )
    return out


def _volume_links(got: _Collector) -> list[dict[str, Any]]:
    out = []
    for v in sorted(got.volumes, key=lambda v: (v["run_id"], v["volume"])):
        for (run_id, serial), n in sorted(got.shortcuts.items()):
            if serial == v["volume_serial"] and run_id != v["run_id"]:
                out.append(
                    {
                        **v,
                        "shortcut_run_id": run_id,
                        "shortcuts": n,
                        "computer_names": _computers_of(got, run_id),
                    }
                )
    return out


def _sid_key(sid: str) -> tuple[Any, ...]:
    return tuple(int(p) if p.isdigit() else p for p in sid.split("-"))


def _describe(sid: str) -> str:
    from forensic_analyze.modules import users  # noqa: PLC0415 - heavy; only when building

    return users.describe_sid(sid)


def names_for_this_run(table: dict[str, Any]) -> dict[str, tuple[str, str]]:
    """``{SID: (name, run ID that named it)}`` for SIDs with exactly one name in the case."""
    out = {}
    for a in table["accounts"]:
        if a["status"] == "named":
            first = a["named_by"][0]
            out[a["sid"]] = (a["names"][0], first["run_id"])
    return out
