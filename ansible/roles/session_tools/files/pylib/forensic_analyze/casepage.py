"""The case page (task 4K.5): everything a case holds, from all its runs, on one page.

A case builds up over runs (decision log 2026-12-02): the file list and the Recycle Bin in one
run, the pictures in the next. ``build(case_dir)`` writes ``<output>/review/<case>/index.html``
from the case record (``caserecord``), beside the runs' own pages and outside every signed run
folder, so it is rebuilt after each run. Per drive it shows how the drive was identified, its
anchor hash, each step's latest result with a link to the run that has it, and every run of the
case, used or not and why. Values are escaped; no text from evidence is shown.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from airlock_common import timeutil
from forensic_analyze import caserecord, homepage, progress

CASE_PAGE = "index.html"
_MARKER = re.compile(r"__[A-Z]+__")
_e, _rel = homepage._e, homepage._rel


def page_path(case_dir: Path) -> Path:
    case = Path(case_dir).resolve()
    return case.parents[1] / "review" / case.name / CASE_PAGE


def _run_link(case: Path, page_dir: Path, run_id: str) -> str:
    run = case / run_id
    home = page_dir / run_id / homepage.HOME_NAME
    target = home if home.is_file() else run / "report.html"
    if target.is_file():
        return f'<a href="{_rel(page_dir, target)}">{_e(run_id)}</a>'
    return _e(run_id)


def _drive(case: Path, page_dir: Path, d: dict[str, Any]) -> str:
    ident = d.get("identity") or {}
    name = " ".join(str(ident.get(k) or "") for k in ("model", "serial")).strip()
    name = name or str(ident.get("name") or "drive")
    size = int(ident.get("size_bytes") or 0)
    head = f"<h2>{_e(name)}{_e(', ' + progress.size_text(size)) if size else ''}</h2>"
    anchor = d.get("anchor")
    if anchor:
        took = anchor.get("duration_s")
        link = _run_link(case, page_dir, anchor["run_id"])
        anchor_text = (
            f"<p class=ok>Anchor: hashed in full in run {link}"
            f" ({_e(str(anchor.get('finished_utc') or '')[:10])}"
            + (f", {_e(progress.duration_text(float(took)))}" if took else "")
            + f"). SHA-256 <code>{_e(anchor.get('sha256'))}</code>. Later runs check it is the "
            "same drive by its serial, size and first and last MiB.</p>"
        )
    else:
        anchor_text = (
            "<p class=warn>No full hash of this drive in the case yet: the next run hashes it.</p>"
        )
    rows = []
    for name_, st in sorted(d.get("steps", {}).items(), key=lambda x: str(x[1].get("title"))):
        rows_n = st.get("findings")
        rows.append(
            f"<tr><td>{_e(st.get('title') or name_)}</td><td>{_e(st.get('status'))}"
            + (f" ({_e(st.get('reason'))})" if st.get("reason") else "")
            + f"</td><td class=n>{_e(f'{rows_n:,}') if isinstance(rows_n, int) else ''}</td>"
            f"<td>{_run_link(case, page_dir, st['run_id'])}</td>"
            f"<td>{_e(str(st.get('finished_utc') or '')[:10])}</td></tr>"
        )
    steps = (
        "<table><tr><th>Step</th><th>Latest result</th><th class=n>Rows</th><th>Run</th>"
        "<th>Date</th></tr>" + "".join(rows) + "</table>"
        if rows
        else "<p class=muted>No step has run on this drive yet.</p>"
    )
    return head + anchor_text + steps


def _runs(case: Path, page_dir: Path, runs: list[dict[str, Any]]) -> str:
    if not runs:
        return "<p class=muted>No runs yet.</p>"
    items = []
    for r in runs:
        check = {"full_hash": "hashed in full", "anchor": "checked against the anchor"}.get(
            str(r.get("drive_check") or ""), ""
        )
        state = (
            f"used; drive {check}"
            if r.get("used")
            else f"not used: {r.get('not_used') or 'unknown'}"
        )
        cls = "" if r.get("used") else " class=warn"
        items.append(
            f"<li{cls}>{_run_link(case, page_dir, r['run_id'])}: {_e(r.get('status'))}, "
            f"{_e(state)}</li>"
        )
    return "<ul>" + "".join(items) + "</ul>"


def build(case_dir: str | Path, record: dict[str, Any] | None = None) -> Path:
    """Write the case page for ``case_dir`` (from ``record`` or a fresh case record)."""
    case = Path(case_dir).resolve()
    rec = record if record is not None else caserecord.build(case)
    out = page_path(case)
    page_dir = out.parent
    drives = "".join(_drive(case, page_dir, d) for d in rec.get("drives") or [])
    together = (
        '<p><a class=big href="review.html">Review everything the case holds</a>: every file '
        "with what all the runs found about it, laid one over another (a later run's finding "
        "replaces an earlier one). Its database is <code>case.sqlite</code> beside this page.</p>"
        if (page_dir / "review.html").is_file()
        else ""
    )
    if (page_dir / "report.html").is_file():  # task 4K.6
        together += (
            '<p><a class=big href="report.html">The case report</a>: every run, how the drive '
            "was checked in each, and the results of all of them, by category.</p>"
        )
    values = {
        "__TITLE__": _e(f"Case {case.name}"),
        "__CASE__": _e(case.name),
        "__TOGETHER__": together,
        "__DRIVES__": drives or "<p class=muted>No usable run yet.</p>",
        "__RUNS__": _runs(case, page_dir, rec.get("runs") or []),
        "__BUILT__": _e(timeutil.iso(micro=False)),
    }
    page = _MARKER.sub(lambda m: values[m.group(0)], PAGE)
    page_dir.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{CASE_PAGE}.tmp")
    tmp.write_text(page, encoding="utf-8")
    tmp.replace(out)
    return out


PAGE = (
    homepage.HEAD
    + """<h1>Case __CASE__</h1>
<p class=muted>Everything the case holds, from all its runs. Each run stays signed as it was; this
page is rebuilt from them after every run.</p>
__TOGETHER__
__DRIVES__
<h2>Runs</h2>
__RUNS__
<p class=muted>This page was written by AIRLOCK at __BUILT__ (UTC). It is not part of any signed
run.</p>
</body></html>
"""
)
