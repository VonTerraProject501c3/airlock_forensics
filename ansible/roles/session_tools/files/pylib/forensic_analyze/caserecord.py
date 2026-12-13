"""The case record: what a case holds, rebuilt from its signed runs (task 4K.1).

A case (``<output>/cases/<case_id>/``) builds up over runs: one run lists the files and the Recycle
Bin, a later one adds the pictures, and so on (decision log 2026-12-02). Each run stays a signed
examination that is never changed; ``case.json`` beside them is derived from them and written
again after every run, never read back as a source of truth. For each drive of the case it says:

* the drive's identity (model, serial, size, the hash of its first and last MiB) as the first
  usable run recorded it;
* the anchor: the first usable run that hashed the drive in full, with that hash. Later runs of
  the drive check it against the anchor instead of hashing it again (4K.3);
* each step's latest result (run, time, status, rows), so a new run offers only what is not done.

A run is used only when its signed list verifies for ``run.json`` (``signing.verify_files``) and it
is complete; any other run is listed with the reason and not used (fail closed).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from airlock_common import jsonio
from forensic_analyze import signing

CASE_NAME = "case.json"
RUN_JSON = "run.json"
SCHEMA = 1
_RUN_ID = re.compile(r"^R-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$")


def runs_of(case_dir: Path) -> list[Path]:
    """The case's run folders, oldest first (a run ID starts with its UTC start time)."""
    if not case_dir.is_dir():
        return []
    return sorted(d for d in case_dir.iterdir() if d.is_dir() and _RUN_ID.match(d.name))


def drive_key(target: dict[str, Any]) -> str:
    """One drive across runs: its kind, serial (or name for an image file) and size."""
    who = str(target.get("serial") or "").strip() or str(target.get("name") or "").strip()
    return f"{target.get('kind') or '?'}:{who or '?'}:{target.get('size_bytes') or '?'}"


def full_hash(doc: dict[str, Any]) -> dict[str, Any] | None:
    """The whole-drive hash a run took, if it took one that completed; None otherwise."""
    hashes = doc.get("hashes") or {}
    if hashes.get("method") == "anchor":
        return None  # checked against an anchor (4K.3), not hashed
    for key in ("after", "before"):
        h = hashes.get(key) or {}
        if h.get("sha256") and h.get("complete", True) and not h.get("error"):
            return {
                "which": key,
                "sha256": h["sha256"],
                "md5": h.get("md5"),
                "finished_utc": h.get("finished_utc"),
                "duration_s": h.get("duration_s"),
            }
    return None


def _usable(run: Path) -> tuple[dict[str, Any] | None, str]:
    """``(run.json, "")`` for a run the case may use; ``(doc or None, why not)`` otherwise."""
    if not (run / RUN_JSON).is_file():
        return None, "no run.json"
    try:
        doc = jsonio.load_json(run / RUN_JSON)
    except (OSError, ValueError) as exc:
        return None, f"run.json unreadable: {exc}"
    if not isinstance(doc, dict):
        return None, "run.json is not an object"
    if doc.get("status") != "complete":
        return doc, f"status {doc.get('status')!r}, not complete"
    try:
        problems = signing.verify_files(run, [RUN_JSON])
    except (OSError, ValueError) as exc:
        problems = [str(exc)]
    if problems:
        return doc, "signature: " + "; ".join(problems)
    return doc, ""


def _identity(target: dict[str, Any]) -> dict[str, Any]:
    keep = ("kind", "model", "serial", "size_bytes", "name")
    out = {k: target.get(k) for k in keep if target.get(k) not in (None, "")}
    sample = target.get("sample") or {}
    if sample.get("sha256"):
        out["sample"] = {"sha256": sample["sha256"], "bytes_each_end": sample.get("bytes_each_end")}
    return out


def build(case_dir: str | Path) -> dict[str, Any]:
    """The case record of ``case_dir`` (not written; see ``write``)."""
    case = Path(case_dir)
    runs: list[dict[str, Any]] = []
    drives: dict[str, dict[str, Any]] = {}
    loaded = [(run, doc or {}, why) for run in runs_of(case) for doc, why in [_usable(run)]]
    # A run ID holds its start to the second; runs started in the same second are ordered by
    # how many runs each builds on (a later run builds on the earlier ones).
    loaded.sort(key=lambda x: (x[0].name[:18], len(x[1].get("builds_on") or []), x[0].name))
    for run, doc, why in loaded:
        target = doc.get("target") or {}
        entry: dict[str, Any] = {
            "run_id": run.name,
            "status": doc.get("status"),
            "finished_utc": doc.get("finished_utc"),
            "used": not why,
            "drive": drive_key(target) if target else None,
            "builds_on": list(doc.get("builds_on") or []),
        }
        if why:
            entry["not_used"] = why
        runs.append(entry)
        if why or not target:
            continue
        drive = drives.setdefault(
            entry["drive"],
            {
                "key": entry["drive"],
                "identity": _identity(target),
                "anchor": None,
                "runs": [],
                "steps": {},
            },
        )
        drive["runs"].append(run.name)
        h = full_hash(doc)
        entry["drive_check"] = (
            "full_hash" if h else str((doc.get("hashes") or {}).get("method") or "none")
        )
        if h and drive["anchor"] is None:
            drive["anchor"] = {"run_id": run.name, **h}
        closing = doc.get("closing")
        if closing:  # task 4K.7: a closed case; a later run starts from this run's hash
            drive["closed"] = {"run_id": run.name, "utc": closing.get("utc"),
                               "match": closing.get("match")}  # fmt: skip
            entry["drive_check"] = "closing"
            if h:
                drive["anchor"] = {"run_id": run.name, **h}
        for m in doc.get("modules") or []:
            name = str(m.get("name") or "")
            if not name:
                continue
            drive["steps"][name] = {
                "title": m.get("title") or name,
                "status": m.get("status"),
                "findings": m.get("findings"),
                "reason": m.get("reason") or "",
                "run_id": run.name,
                "finished_utc": doc.get("finished_utc"),
            }
    for d in drives.values():
        d["done"] = sorted(n for n, s in d["steps"].items() if s["status"] == "ok")
    return {
        "schema": SCHEMA,
        "case_id": case.name,
        "runs": runs,
        "drives": [drives[k] for k in sorted(drives)],
    }


def write(case_dir: str | Path) -> Path:
    """Build the case record and write it as ``case.json`` beside the runs."""
    case = Path(case_dir)
    out = case / CASE_NAME
    jsonio.dump_json(out, build(case))
    return out


def drive_of(record: dict[str, Any], target: dict[str, Any]) -> dict[str, Any] | None:
    """The record's entry for the drive ``target`` describes, if the case has seen it."""
    key = drive_key(target)
    return next((d for d in record.get("drives") or [] if d["key"] == key), None)


def done_steps(drive: dict[str, Any] | None) -> dict[str, str]:
    """Task 4K.2: each step done on the drive, with where: "done in R-... (2026-12-02, 12 rows)"."""
    if not drive:
        return {}
    out = {}
    for name in drive.get("done") or []:
        st = drive["steps"][name]
        when = str(st.get("finished_utc") or "")[:10]
        rows = st.get("findings")
        detail = ", ".join(
            x for x in (when, f"{rows:,} rows" if isinstance(rows, int) else "") if x
        )
        out[name] = f"done in {st['run_id']}" + (f" ({detail})" if detail else "")
    return out


def for_target(
    output_root: str | Path, case_id: str, target: dict[str, Any]
) -> dict[str, Any] | None:
    """The case record's entry for ``target`` in case ``case_id`` on ``output_root``, or None."""
    return drive_of(build(Path(output_root) / "cases" / case_id), target)
