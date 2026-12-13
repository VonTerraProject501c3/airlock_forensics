"""The run's home page (task 4J.4): one page to start from when a run ends.

On 2026-12-02 a run finished after a night and nothing opened; the analyst had to look for the
report and the review page. ``build(run_dir)`` writes ``<output>/review/<case>/<run>/index.html``
beside the review page (outside the signed run folder, so it can be rebuilt at any time) with:
what the run was and whether it is complete, hashed and signed; links to the report and the
review page; each results file with its size and how to open it (files too big for a browser
are named, not linked); the steps with their outcome; where the kept copies are; how to open the
ask window; and the case's other runs. ``forensic-view --home`` opens it with no network, and
forensic-analyze opens it when a run ends.

Every value on the page is escaped. Values come from ``run.json`` and file names AIRLOCK wrote;
the case and examiner fields are typed by the analyst, and no text from evidence is shown.
"""

from __future__ import annotations

import html
import os
import re
import urllib.parse
from pathlib import Path
from typing import Any

from airlock_common import jsonio, timeutil
from forensic_analyze import describemore, progress, review, videomore

HOME_NAME = "index.html"
_MARKER = re.compile(r"__[A-Z]+__")
PENDING = (
    "The steps are done and the results can be read. The drive is still being hashed; the run "
    "is signed when that finishes."
)
LINK_MAX_BYTES = 50_000_000  # bigger files are named, not linked: a browser cannot show them
RESULTS = (
    ("report.html", "The report", "Open it from the link above."),
    ("findings.csv", "Every finding as a table",
     "LibreOffice Calc opens up to 1,048,576 rows; for more, use the review page or the ask "
     "window."),
    ("case.sqlite", "The case database",
     "Open it with “AIRLOCK ask the database” (questions in plain words) or "
     "“AIRLOCK case database” (DB Browser, read-only) in the menu."),
    ("findings.jsonl", "The system of record: every finding, one per line, as signed", ""),
    ("findings.bodyfile", "The timeline in bodyfile form, for mactime and other timeline tools",
     ""),
    ("run.json", "The run record: choices, tools, hashes, times", ""),
    ("outputs.sha256", "The signed list of every file of the run",
     "Check it with forensic-analyze --verify RUN_FOLDER."),
)  # fmt: skip


def home_path(run_dir: Path) -> Path:
    return review.review_dir(run_dir) / HOME_NAME


def _rel(page_dir: Path, target: Path) -> str:
    return urllib.parse.quote(Path(os.path.relpath(target, page_dir)).as_posix())


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _state(doc: dict[str, Any], run_dir: Path, hash_pending: bool) -> list[tuple[str, str]]:
    """(class, sentence) lines saying where the run stands."""
    out: list[tuple[str, str]] = []
    status = str(doc.get("status") or "unknown")
    if status == "complete":
        finished = str(doc.get("finished_utc") or "")
        when = f"{finished[:19]}Z" if len(finished) >= 19 else "an unknown time"
        out.append(("ok", f"Complete at {when} (UTC)."))
    elif hash_pending:
        out.append(("wait", PENDING))
    else:
        out.append(("warn", f"Not finished: status {status}. Continue it from the guided "
                            "analysis."))  # fmt: skip
    integ = doc.get("integrity") or {}
    if integ.get("ok") is False:
        problems = "; ".join(str(p) for p in integ.get("problems") or []) or "see run.json"
        out.append(("warn", f"Integrity warnings: {problems}."))
    sha = str(((doc.get("hashes") or {}).get("after") or (doc.get("hashes") or {}).get("before")
               or {}).get("sha256") or "")  # fmt: skip
    if sha and sha != "0" * 64:
        out.append(("ok", f"Drive SHA-256: {sha}"))
    anchor = (doc.get("hashes") or {}).get("anchor") if (doc.get("hashes") or {}).get(
        "method") == "anchor" else None  # fmt: skip
    if anchor:
        out.append(("ok", f"Drive not hashed again: shown to be the drive hashed in run "
                          f"{anchor.get('run_id')} (SHA-256 {anchor.get('sha256')})."))  # fmt: skip
    closing = doc.get("closing")
    if closing:  # task 4K.7
        anchor = (closing.get("anchor") or {}).get("run_id")
        out.append(
            ("ok", f"Case closed: the drive's hash matches the anchor run {anchor}.")
            if closing.get("match")
            else ("warn", f"Case closing: the drive's hash does not match the anchor run {anchor}.")
        )
    if (run_dir / "outputs.sha256.sig").is_file():
        out.append(("ok", "Signed: outputs.sha256 and its signature are in the run folder."))
    elif status == "complete":
        out.append(("warn", "Not signed: see run.json and the session log."))
    waiting = describemore.waiting(doc) if status == "complete" else 0
    if waiting:  # task 4M.7
        out.append(("muted", f"{waiting:,} cleared pictures have no AI description yet; each "
                             "was screened. To have more described, open “AIRLOCK "
                             "describe more pictures” in the menu with the drive "
                             "attached."))  # fmt: skip
    sampled = videomore.waiting(doc) if status == "complete" else 0
    if sampled:  # task 4N.11
        out.append(("warn", f"{sampled:,} videos were only sampled, not screened over their "
                            "whole length: none is cleared, kept, transcribed or described. "
                            "To screen them in full, open “AIRLOCK screen videos in "
                            "full” in the menu with the drive attached."))  # fmt: skip
    for stop in doc.get("stops") or []:
        out.append(("muted", f"Stopped by the analyst at {stop.get('utc')} while "
                             f"{stop.get('during')}; resumed afterwards."))  # fmt: skip
    return out


def _steps(doc: dict[str, Any]) -> str:
    rows = []
    for m in doc.get("modules") or []:
        secs = float(m.get("duration_s") or 0)
        took = progress.duration_text(secs) if secs else ""
        reason = f" ({m.get('reason')})" if m.get("reason") else ""
        rows.append(
            f"<tr><td>{_e(m.get('title') or m.get('name'))}</td>"
            f"<td>{_e(m.get('status'))}{_e(reason)}</td>"
            f"<td class=n>{int(m.get('findings') or 0):,}</td><td class=n>{_e(took)}</td></tr>"
        )
    if not rows:
        return "<p class=muted>No step has finished yet.</p>"
    return ("<table><tr><th>Step</th><th>Outcome</th><th class=n>Findings</th>"
            "<th class=n>Time</th></tr>" + "".join(rows) + "</table>")  # fmt: skip


def _files(run_dir: Path, page_dir: Path) -> str:
    rows = []
    for name, what, how in RESULTS:
        path = run_dir / name
        if not path.is_file():
            continue
        size = path.stat().st_size
        if size <= LINK_MAX_BYTES:
            label = f'<a href="{_rel(page_dir, path)}">{_e(name)}</a>'
        else:
            label = f"{_e(name)}"
        hint = how if size <= LINK_MAX_BYTES else f"{how} Too big to open in a browser.".strip()
        rows.append(
            f"<tr><td>{label}</td><td class=n>{_e(progress.size_text(size))}</td>"
            f"<td>{_e(what)}{('<br><span class=muted>' + _e(hint) + '</span>') if hint else ''}"
            "</td></tr>"
        )
    folder = f"<p class=muted>Run folder: <code>{_e(run_dir)}</code></p>"
    return folder + "<table>" + "".join(rows) + "</table>"


def _copies(run_dir: Path) -> str:
    rows = []
    for export in sorted((run_dir / "modules").glob("*/export")):
        count = sum(1 for p in export.rglob("*") if p.is_file() and not p.name.startswith("."))
        if count:
            rows.append(f"<li>{_e(export.parent.name)}: {count:,} file(s) in "
                        f"<code>{_e(export.relative_to(run_dir))}</code></li>")  # fmt: skip
    if not rows:
        return "<p class=muted>No copies of evidence files were kept in this run.</p>"
    return ("<p>Pictures screening cleared are shown in the review page. Every kept copy is in "
            "the signed list.</p><ul>" + "".join(rows) + "</ul>")  # fmt: skip


def _other_runs(run_dir: Path, page_dir: Path) -> str:
    rows = []
    for other in sorted(run_dir.parent.glob("R-*"), reverse=True):
        if other == run_dir or not (other / "run.json").is_file():
            continue
        try:
            doc = jsonio.load_json(other / "run.json")
        except (OSError, ValueError):
            continue
        home = home_path(other)
        target = home if home.is_file() else other / "report.html"
        link = (f'<a href="{_rel(page_dir, target)}">{_e(other.name)}</a>' if target.is_file()
                else _e(other.name))  # fmt: skip
        tgt = doc.get("target") or {}
        drive = " ".join(str(tgt.get(k) or "") for k in ("model", "serial")).strip()
        rows.append(f"<li>{link}: {_e(doc.get('status'))}, {_e(drive or 'drive not recorded')}"
                    f", {_e(doc.get('finished_utc') or '')}</li>")  # fmt: skip
    if not rows:
        return "<p class=muted>This is the only run of the case so far.</p>"
    return "<ul>" + "".join(rows) + "</ul>"


def build(run_dir: str | Path, *, hash_pending: bool = False) -> Path:
    """Write the home page for ``run_dir`` and return its path."""
    run = Path(run_dir).resolve()
    page_dir = review.review_dir(run)
    doc = jsonio.load_json(run / "run.json")
    case = (doc.get("case") or {}).get("case_id") or run.parent.name
    tgt = doc.get("target") or {}
    drive = " ".join(str(tgt.get(k) or "") for k in ("model", "serial")).strip()
    size = int(tgt.get("size_bytes") or 0)
    drive_text = (drive or "drive not recorded") + (f", {progress.size_text(size)}" if size else "")
    report = run / "report.html"
    review_page = page_dir / review.REVIEW_NAME
    links = []
    if report.is_file():
        links.append(f'<a class=big href="{_rel(page_dir, report)}">Read the report</a>')
    else:
        links.append("<span class=big-off>The report is written when the run ends</span>")
    if review_page.is_file():
        links.append(f'<a class=big href="{review.REVIEW_NAME}">Review the findings</a>')
    else:
        links.append("<span class=big-off>Review page: open “AIRLOCK review findings”"
                     "</span>")  # fmt: skip
    state = "".join(f"<p class={c}>{_e(s)}</p>" for c, s in _state(doc, run, hash_pending))
    values = dict(
        (
            ("__TITLE__", _e(f"{case} {run.name}")),
            ("__CASE__", _e(case)),
            ("__RUN__", _e(run.name)),
            ("__EXAMINER__", _e((doc.get("case") or {}).get("examiner") or "not recorded")),
            ("__DRIVE__", _e(drive_text)),
            ("__STATE__", state),
            ("__LINKS__", "".join(links)),
            ("__FILES__", _files(run, page_dir)),
            ("__STEPS__", _steps(doc)),
            ("__COPIES__", _copies(run)),
            ("__OTHERS__", _other_runs(run, page_dir)),
            ("__BUILT__", _e(timeutil.iso(micro=False))),
        )
    )
    # One pass, so a value that happens to contain a marker is never filled in again.
    page = _MARKER.sub(lambda m: values[m.group(0)], PAGE)
    page_dir.mkdir(parents=True, exist_ok=True)
    out = page_dir / HOME_NAME
    tmp = out.with_name(f".{HOME_NAME}.tmp")
    tmp.write_text(page, encoding="utf-8")
    tmp.replace(out)
    return out


HEAD = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>__TITLE__</title>
<style>
:root{--bg:#f6f6f4;--fg:#1d1d1b;--muted:#6b6b66;--line:#d9d9d4;--accent:#2b5c8a;--ok:#2d6a3e;
--warn:#9a5b00}
@media (prefers-color-scheme:dark){:root{--bg:#1c1c1b;--fg:#e9e9e4;--muted:#a3a39c;
--line:#3a3a37;--accent:#8db7e0;--ok:#86c79a;--warn:#e7b363}}
body{margin:0 auto;max-width:960px;padding:16px;background:var(--bg);color:var(--fg);
font:15px/1.5 system-ui,sans-serif}
h1{font-size:22px;margin:8px 0}h2{font-size:17px;margin:24px 0 8px;border-bottom:1px solid
var(--line)}a{color:var(--accent)}.muted{color:var(--muted)}.ok{color:var(--ok)}
.warn{color:var(--warn);font-weight:600}.wait{color:var(--accent);font-weight:600}
.links{display:flex;flex-wrap:wrap;gap:12px;margin:16px 0}
.big{display:inline-block;padding:14px 22px;border-radius:8px;background:var(--accent);
color:var(--bg);text-decoration:none;font-size:17px;font-weight:600}
.big-off{display:inline-block;padding:14px 22px;border-radius:8px;border:1px dashed var(--line);
color:var(--muted)}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);
padding:6px 8px;text-align:left;vertical-align:top}.n{text-align:right;white-space:nowrap}
code{word-break:break-all}
</style></head><body>
"""

PAGE = (
    HEAD
    + """<h1>Case __CASE__, run __RUN__</h1>
<p class=muted>Examiner: __EXAMINER__. Drive: __DRIVE__.</p>
__STATE__
<div class=links>__LINKS__</div>
<h2>Ask questions about the findings</h2>
<p>Open “AIRLOCK ask the database” from the dock. It turns a question in plain words
into a query of the case database and shows the rows it found, with their finding IDs.</p>
<h2>Results files</h2>
__FILES__
<h2>Steps</h2>
__STEPS__
<h2>Copies of evidence files</h2>
__COPIES__
<h2>Other runs of this case</h2>
<p><a href="../index.html">Everything the case holds, from all its runs</a></p>
__OTHERS__
<p class=muted>This page was written by AIRLOCK at __BUILT__ (UTC). It is not part of the signed
run; “AIRLOCK results” in the dock writes it again and opens it.</p>
</body></html>
"""
)
