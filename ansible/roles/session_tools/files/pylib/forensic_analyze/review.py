"""The review window (task 4I.27): one page to look through a finished run.

``build(run_dir)`` writes ``<output>/review/<case>/<run>/review.html`` (beside the run, never
inside it, so the signed folder is untouched) from the run's ``case.sqlite``: every file of
``v_files`` with its categories (pictures, pictures from thumbnail caches, video, audio,
documents, deleted, carved, Recycle Bin, hash-set results, flagged, AI-described), filters
(text, deleted, owner account, extension), a details pane with every finding ID, and a grid of
pictures. ``forensic-view --review`` opens it in the viewer with no network and the run and the
review folder read-only.

A picture is shown only when all of these hold, else its tile is grey and says why:

* screening cleared it (``files.sensitive_flag`` = 0; a thumbnail's own row says it was kept);
  a flagged picture shows its labels, never the picture, and an unscreened one is never shown;
* its kept copy (``modules/images/export/``, a carved file, or ``export/thumbnails/``) is in the
  run's signed list (``outputs.sha256``, whose signature verifies) with the SHA-256 the findings
  record for it, and has the size the findings record. The copies are not hashed again here:
  on a large drive that would take hours; ``forensic-analyze --verify RUN_DIR`` does it.

Task 4O.1: every picture and thumbnail says why it was flagged or cleared: the short reason on
its tile (which score was at or over which threshold) and, in the details pane, one line per
screening row with the models' scores and thresholds (``screening``), read from the run's
screening rows by the content's SHA-256.

Text from evidence (names, paths, descriptions) is put in the page as JSON data and shown only
as text (``textContent``), never as markup. The page loads nothing but its own data parts and the
kept copies.

The file list is not inline (task 4J.14): on the 2026-12-01 run an inline list made a 63 MB page.
It is written in parts of ``PART_ROWS`` rows to ``review-data/part-NNNN.js`` beside the page, each
a script that hands its rows to the page (``RV.part(n, [...])``; a page opened from a file may load
scripts beside it, not read data files). The page itself holds only the counts and which parts
hold each category, and loads a category's parts one after another as it is shown.

Task 4L.3: "Search inside documents and transcripts" looks through every text in the
database's ``texts`` table (``forensic_analyze.textindex``): a word index split by each word's
first two characters (``review-data/ix-<hex>.js``, loaded per search word) and the texts in parts
(``review-data/tx-NNNN.js``, loaded only to show the passage around a hit). Every search word
(two characters or more) must start a word of the text; a hit opens its file's details.
"""

from __future__ import annotations

import html
import json
import os
import re
import shutil
import sqlite3
import urllib.parse
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from airlock_ai.audio import AUDIO_EXTENSIONS
from airlock_ai.documents import DOCUMENT_EXTENSIONS
from airlock_ai.screen import IMAGE_EXTENSIONS
from airlock_ai.video import VIDEO_EXTENSIONS
from airlock_common import timeutil
from forensic_analyze import signing, textindex
from forensic_analyze.export_sqlite import SQLITE_NAME, _entry
from forensic_analyze.inventory_index import index_path, iter_files

REVIEW_NAME = "review.html"
DATA_DIR = "review-data"
MAX_ROWS = 200_000
PART_ROWS = 5_000
_EXPORT = re.compile(r"^v([0-9]+)_([0-9][0-9-]*)(\.[A-Za-z0-9]+)?$")
_RECYCLE = re.compile(r"/\$recycle\.bin/|/recycler/", re.IGNORECASE)
CATEGORIES = (
    ("all", "All files"),
    ("pictures", "Pictures"),
    ("thumbs", "Pictures from thumbnail caches"),
    ("video", "Video"),
    ("audio", "Audio"),
    ("documents", "Documents"),
    ("deleted", "Deleted"),
    ("carved", "Carved"),
    ("recycle", "Recycle Bin"),
    ("hashsets", "Hash-set results"),
    ("flagged", "Flagged by screening"),
    ("described", "AI-described"),
)
# Columns of the page's rows, in order (the page reads them by name).
FIELDS = (
    "id", "path", "name", "ext", "kind", "size", "deleted", "created", "modified", "accessed",
    "changed", "owner", "owner_sid", "md5", "sha256", "hash_result", "hash_sets", "flag",
    "labels", "ai", "ai_model", "ai_finding", "findings", "runs", "cats", "pic", "src", "note",
    "where", "copy", "copy_note", "why", "screening",
)  # fmt: skip
# Task 4J.5: a kept copy is linked only when the viewer shows that kind itself; any other kind
# would be saved to the analyst's home folder by the browser. Media must be cleared by screening.
LINKABLE = frozenset({
    "jpg", "jpeg", "png", "gif", "webp", "bmp", "pdf", "txt", "mp4", "webm", "ogg", "ogv", "mp3",
    "wav", "m4a", "oga",
})  # fmt: skip
SCREENED = frozenset({"pictures", "thumbs", "video", "audio"})
OPEN_HINT = (
    "To open the file itself: in \u201cAIRLOCK ask the database\u201d, show its row and press "
    "\u201cOpen the file of the selected row\u201d. It is copied out of the drive read-only, "
    "checked against its recorded hash, and the opening is recorded in the run."
)
PIC_TEXT = {
    "shown": "",
    "flagged": "Flagged by screening: not shown",
    "not_screened": "Not screened: not shown",
    "no_copy": "No kept copy",
    "not_verified": "Kept copy not in the signed list with its recorded hash: not shown",
    "unsigned": "The run's signed list does not verify: no picture is shown",
}


# Task 4O.1: the rows that say how a file was screened, and the scores behind the verdict.
_SCREEN_SQL = (
    "SELECT sha256, artifact_type, source_tool, tool_version, score, threshold, label, "
    "sensitive_flag, text, message FROM findings WHERE sha256 IS NOT NULL AND "
    "(substr(artifact_type, 1, 7) = 'screen_' OR artifact_type = 'carved_media_removed') "
    "ORDER BY rowid"
)
SCREEN_NOTE = (
    "Classifier scores: AI-generated, for triage, not evidence. A score at or over its "
    "threshold flags the file. The thresholds are provisional until they are measured (task "
    "4B.16), so a cleared file is only \u201cnot flagged by these models at these "
    "thresholds\u201d."
)


class ReviewError(Exception):
    """The page cannot be built; the text says why."""


def review_dir(run_dir: Path) -> Path:
    real = run_dir.resolve()
    if len(real.parents) < 3 or real.parents[1].name != "cases":
        raise ReviewError(f"{run_dir} is not a run folder under <output>/cases/")
    return real.parents[2] / "review" / real.parent.name / real.name


def _copies(run_dir: Path) -> dict[tuple[int, str], str]:
    """``{(volume, inode): run-relative path}`` of the steps' kept copies (the images step's
    first; task 4J.5 adds video, audio, documents and the others)."""
    out: dict[tuple[int, str], str] = {}
    exports = [run_dir / "modules" / "images" / "export"]
    exports += sorted(p for p in (run_dir / "modules").glob("*/export") if p not in exports)
    for export in exports:
        for p in sorted(export.iterdir()) if export.is_dir() else []:
            m = _EXPORT.match(p.name)
            if m and p.is_file():
                out.setdefault((int(m.group(1)), m.group(2)), p.relative_to(run_dir).as_posix())
    return out


def _kept_copy(
    checker: _Checker, where: tuple[Path, Path], rel: str, r: dict[str, Any], cats: list[str]
) -> tuple[str, str]:
    """Task 4J.5: (link to the kept copy, or "", and a note) for the details pane."""
    if not rel:
        return "", ""
    state = checker.check(rel, r.get("sha256"), r.get("size_bytes"))
    if state != "shown":
        return "", PIC_TEXT.get(state, "")
    flag = r.get("sensitive_flag")
    if flag == 1 or (SCREENED & set(cats) and flag != 0):
        return "", "A copy is kept, but screening did not clear it: not linked"
    ext = rel.rsplit(".", 1)[-1].lower() if "." in rel.rsplit("/", 1)[-1] else ""
    if ext not in LINKABLE:
        return "", f"A copy is kept in the run folder: {rel}"
    return _src(*where, rel), f"Kept copy, in the signed list: {rel}"


def _inodes(run_dir: Path) -> dict[tuple[str, str], tuple[int, str]]:
    """``{(path, entry): (volume, inode)}`` from the inventory index."""
    out = {}
    for e in iter_files(run_dir):
        key = (str(e.get("path")), _entry(str(e.get("inode_ref") or "")) or "")
        out[key] = (int(e.get("volume_index", 0)), str(e.get("inode")))
    return out


class _Checker:
    """Whether a kept copy may be shown: in the verified signed list with its recorded hash."""

    def __init__(self, run_dir: Path) -> None:
        self.run_dir = run_dir
        problems = signing.signature_problems(run_dir)
        self.digests = signing.listed_digests(run_dir) if not problems else {}
        self.signed = not problems and bool(self.digests)

    def check(self, rel: str | None, sha256: str | None, size: int | None) -> str:
        if not self.signed:
            return "unsigned"
        if not rel:
            return "no_copy"
        p = self.run_dir / rel
        if not p.is_file():
            return "no_copy"
        if not sha256 or self.digests.get(rel) != sha256:
            return "not_verified"
        if size is not None and p.stat().st_size != size:
            return "not_verified"
        return "shown"


def _src(review: Path, run_dir: Path, rel: str) -> str:
    target = os.path.relpath(run_dir / rel, review)
    return urllib.parse.quote(Path(target).as_posix())


def _num(v: Any, places: int) -> str:
    try:
        return f"{float(v):.{places}f}"
    except (TypeError, ValueError):
        return "unknown"


def _screen_line(row: tuple[Any, ...]) -> tuple[str, str]:
    """(line for the details pane, short reason when the row flags the file, else "")."""
    _sha, kind, tool, version, score, limit, label, flag, text, message = row
    over = "at or over the threshold: flagged" if flag else "under the threshold"
    if kind == "screen_nudity":
        why = f"nudity detector {_num(score, 2)} \u2265 {_num(limit, 2)}" if flag else ""
        return (f"Nudity detector ({tool} {version}): score {_num(score, 3)}, threshold "
                f"{_num(limit, 3)}, {over}.", why)  # fmt: skip
    if kind == "screen_labels":
        why = f"label {label} {_num(score, 4)} \u2265 {_num(limit, 4)}" if flag else ""
        line = (f"Zero-shot labels ({tool} {version}): highest is {label} at {_num(score, 4)}, "
                f"threshold {_num(limit, 4)}, {over}.")  # fmt: skip
        return line + (f" Every label: {text}." if text else ""), why
    if kind == "screen_detections":
        return f"Nudity detector regions: {text}.", ""
    return str(message or kind) + (f" ({text})" if text else ""), ""


def screening(con: sqlite3.Connection) -> dict[str, dict[str, Any]]:
    """Task 4O.1: ``{sha256: {"flag", "why", "lines"}}`` from a run's screening rows: whether
    the models flagged the content, the short reason (which score at or over which threshold)
    and one line per row with the scores. Every value is made by AIRLOCK's code; no evidence
    text is in them."""
    out: dict[str, dict[str, Any]] = {}
    for row in con.execute(_SCREEN_SQL):
        s = out.setdefault(str(row[0]), {"flag": None, "why": [], "lines": []})
        line, why = _screen_line(row)
        if line not in s["lines"]:
            s["lines"].append(line)
        if why and why not in s["why"]:
            s["why"].append(why)
        if row[1] in ("screen_nudity", "screen_labels") and row[7] is not None:
            s["flag"] = max(int(row[7]), s["flag"] or 0)
    return out


def _why(scr: dict[str, Any] | None) -> tuple[str, list[str]]:
    if not scr:
        return "", []
    return "; ".join(scr["why"]), list(scr["lines"])


def _cats(r: dict[str, Any], ext: str) -> list[str]:
    cats = ["all"]
    dot = f".{ext}" if ext else ""
    for key, exts in (
        ("pictures", IMAGE_EXTENSIONS),
        ("video", VIDEO_EXTENSIONS),
        ("audio", AUDIO_EXTENSIONS),
        ("documents", DOCUMENT_EXTENSIONS),
    ):
        if dot and dot in exts:
            cats.append(key)
    if r.get("deleted"):
        cats.append("deleted")
    if r.get("kind") == "carved":
        cats.append("carved")
    if _RECYCLE.search(str(r.get("path") or "")):
        cats.append("recycle")
    if r.get("hash_result"):
        cats.append("hashsets")
    if r.get("sensitive_flag") == 1:
        cats.append("flagged")
    if r.get("ai_description"):
        cats.append("described")
    return cats


def _rank(cats: list[str]) -> int:
    return 0 if len(cats) > 1 else 1  # files with something to look at first


def _file_rows(con: sqlite3.Connection) -> Iterator[dict[str, Any]]:
    cols = [r[1] for r in con.execute("PRAGMA table_info(files)")]
    for row in con.execute("SELECT * FROM files ORDER BY file_id"):
        yield dict(zip(cols, row, strict=True))


def _thumb_rows(con: sqlite3.Connection) -> Iterator[dict[str, Any]]:
    cur = con.execute(
        "SELECT finding_id, path, size_bytes, sha256, md5, allocated, text, message, datetime "
        "FROM findings WHERE artifact_type = 'thumbnail' ORDER BY rowid"
    )
    for fid, path, size, sha, md5, allocated, text, message, when in cur:
        try:
            doc = json.loads(text or "{}")
        except ValueError:
            doc = {}
        yield {
            "finding_id": fid,
            "path": path,
            "size": size,
            "sha256": sha,
            "md5": md5,
            "deleted": allocated == 0,
            "doc": doc if isinstance(doc, dict) else {},
            "message": message,
            "datetime": when,
        }


class _Run:
    """One run's checks for the page, made once: its signed list and its kept copies."""

    def __init__(self, run_dir: Path) -> None:
        self.dir = run_dir
        self.checker = _Checker(run_dir)
        self.has_index = index_path(run_dir).is_file()
        self._copies: dict[tuple[int, str], str] | None = None
        self._inodes: dict[tuple[str, str], tuple[int, str]] | None = None

    @property
    def copies(self) -> dict[tuple[int, str], str]:
        if self._copies is None:
            self._copies = _copies(self.dir)
        return self._copies

    @property
    def inodes(self) -> dict[tuple[str, str], tuple[int, str]]:
        if self._inodes is None:
            self._inodes = _inodes(self.dir)
        return self._inodes


def _file_item(
    r: dict[str, Any],
    review: Path,
    runs: list[_Run],
    inodes: dict[tuple[str, str], tuple[int, str]],
    screened: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """One ``files`` row as the page shows it. ``runs``: where its kept copy may be, newest
    first (one run on a run's own page; the runs it comes from on the case page)."""
    ext = str(r.get("extension") or "")
    cats = _cats(r, ext)
    pic, src = "", ""
    key = (str(r.get("path")), _entry(str(r.get("inode_ref") or "")) or "")
    vol_inode = inodes.get(key)
    run, kept = runs[0], ""
    if r.get("kind") == "carved":
        kept = str(r.get("path") or "").lstrip("/")
    elif vol_inode:
        run, kept = next(
            ((x, x.copies[vol_inode]) for x in runs if vol_inode in x.copies), (run, "")
        )
    copy, copy_note = _kept_copy(run.checker, (review, run.dir), kept, r, cats)
    where = (
        f"volume {vol_inode[0]}, metadata address {vol_inode[1]}"
        if vol_inode
        else (f"metadata address {r['inode_ref']}" if r.get("inode_ref") else "")
    )
    if r.get("kind") == "carved":
        where = "carved from unused space; the kept copy is the find"
    if "pictures" in cats:
        flag = r.get("sensitive_flag")
        if flag == 1:
            pic = "flagged"
        elif flag is None:
            pic = "not_screened"
        else:
            pic = run.checker.check(kept, r.get("sha256"), r.get("size_bytes"))
            src = _src(review, run.dir, kept) if pic == "shown" else ""
    owner = r.get("owner_account") or r.get("owner_sid") or ""
    why, lines = _why(screened.get(str(r.get("sha256") or "")))
    return {
        "id": r.get("file_id"),
        "path": r.get("path"),
        "name": r.get("filename"),
        "ext": ext,
        "kind": r.get("kind"),
        "size": r.get("size_bytes"),
        "deleted": r.get("deleted"),
        "created": r.get("created"),
        "modified": r.get("modified"),
        "accessed": r.get("accessed"),
        "changed": r.get("metadata_changed"),
        "owner": owner,
        "owner_sid": r.get("owner_sid"),
        "md5": r.get("md5"),
        "sha256": r.get("sha256"),
        "hash_result": r.get("hash_result"),
        "hash_sets": r.get("hash_sets"),
        "flag": r.get("sensitive_flag"),
        "labels": r.get("flag_labels"),
        "ai": r.get("ai_description"),
        "ai_model": r.get("ai_model_sha256"),
        "ai_finding": r.get("ai_finding_id"),
        "findings": r.get("finding_ids"),
        "runs": r.get("runs") or "",
        "cats": cats,
        "pic": pic,
        "src": src,
        "note": PIC_TEXT.get(pic, ""),
        "where": where,
        "copy": copy,
        "copy_note": copy_note,
        "why": why,
        "screening": lines,
    }


def _thumb_item(
    t: dict[str, Any], review: Path, run: _Run, qualify: bool, screened: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    d = t["doc"]
    rel = str(d.get("kept_copy") or "")
    pic = run.checker.check(rel, t["sha256"], t["size"]) if rel else "flagged"
    if not rel and "could not be screened" in str(t["message"]):
        pic = "not_screened"
    scr = screened.get(str(t["sha256"] or ""))
    why, lines = _why(scr)
    orig = str(d.get("original_name") or "")
    fid = f"{run.dir.name}/{t['finding_id']}" if qualify else t["finding_id"]
    return {
        "id": f"thumbnail {fid}",
        "path": f"{t['path']} (entry {d.get('entry')})",
        "name": orig or f"entry {d.get('entry')}",
        "ext": "",
        "kind": "thumbnail",
        "size": t["size"],
        "deleted": t["deleted"],
        "modified": t["datetime"],
        "sha256": t["sha256"],
        "md5": t["md5"],
        "findings": fid,
        "runs": run.dir.name if qualify else "",
        "cats": ["all", "pictures", "thumbs"] + (["flagged"] if pic == "flagged" else []),
        "pic": pic,
        "src": _src(review, run.dir, rel) if pic == "shown" else "",
        "note": PIC_TEXT.get(pic, ""),
        "flag": scr["flag"] if scr else None,
        "why": why,
        "screening": lines,
    }


def _connect(db: Path) -> sqlite3.Connection:
    if not db.is_file():
        raise ReviewError(f"{db.name} is not in {db.parent}; the run has not finished")
    return sqlite3.connect(f"file:{db}?mode=ro", uri=True)


def _page_data(rows: list[tuple[int, int, list[Any]]], signed: bool) -> dict[str, Any]:
    rows.sort(key=lambda x: (x[0], x[1]))
    total = len(rows)
    kept = [r for _rank_, _n, r in rows[:MAX_ROWS]]
    return {
        "open_hint": OPEN_HINT,
        "screen_note": SCREEN_NOTE,
        "fields": list(FIELDS),
        "rows": kept,
        "total": total,
        "left_out": total - len(kept),
        "signed": signed,
        "categories": [list(c) for c in CATEGORIES],
    }


def _texts(con: sqlite3.Connection) -> textindex.PageIndex:
    left = con.execute("SELECT value FROM export_info WHERE key = 'texts_left_out'").fetchone()
    index = textindex.page_index(textindex.read_sql(con))
    index.left_out = int(left[0]) if left and str(left[0]).isdigit() else 0
    return index


def collect(run_dir: Path, review: Path) -> dict[str, Any]:
    """The page's data: rows (as lists in ``FIELDS`` order) and counts."""
    con = _connect(run_dir / SQLITE_NAME)
    run = _Run(run_dir)
    rows: list[tuple[int, int, list[Any]]] = []
    try:
        inodes = _inodes(run_dir)
        screened = screening(con)
        for r in _file_rows(con):
            item = _file_item(r, review, [run], inodes, screened)
            rows.append((_rank(item["cats"]), len(rows), [item[f] for f in FIELDS]))
        for t in _thumb_rows(con):
            item = _thumb_item(t, review, run, qualify=False, screened=screened)
            rows.append((0, len(rows), [item.get(f) for f in FIELDS]))
        texts = _texts(con)
    finally:
        con.close()
    data = _page_data(rows, run.checker.signed)
    data["_texts"] = texts
    return data


def collect_case(case_dir: Path, review: Path, db: Path) -> dict[str, Any]:
    """Task 4K.5: the page's data from the case's runs laid together (``caseview``). A file's
    runs are those its finding IDs name; its kept copy is looked for in them, newest first, and
    its place on the drive in the oldest of them with a file list (the run that listed it). The
    thumbnails come from the run holding each drive's latest images result."""
    con = _connect(db)
    rows: list[tuple[int, int, list[Any]]] = []
    try:
        lay = con.execute("SELECT run_id, steps FROM layers WHERE layer ORDER BY rowid").fetchall()
        order = [name for name, _steps in lay]
        runs = {name: _Run(case_dir / name) for name in order}
        screened = _case_screening(runs)
        for r in _file_rows(con):
            ids = str(r.get("finding_ids") or "").split()
            mine = {i.split("/", 1)[0] for i in ids}
            names = [n for n in order if n in mine]
            r["runs"] = " ".join(names)
            own = [runs[n] for n in reversed(names)] or [runs[order[-1]]]
            listed = next((x for x in reversed(own) if x.has_index), None)
            item = _file_item(r, review, own, listed.inodes if listed else {}, screened)
            rows.append((_rank(item["cats"]), len(rows), [item[f] for f in FIELDS]))
        texts = _texts(con)
    finally:
        con.close()
    for name, steps in lay:
        if "images" not in str(steps).split():
            continue
        run = runs[name]
        tcon = _connect(run.dir / SQLITE_NAME)
        try:
            for t in _thumb_rows(tcon):
                item = _thumb_item(t, review, run, qualify=True, screened=screened)
                rows.append((0, len(rows), [item.get(f) for f in FIELDS]))
        finally:
            tcon.close()
    data = _page_data(rows, all(r.checker.signed for r in runs.values()))
    data["runs"] = order
    data["_texts"] = texts
    return data


def _case_screening(runs: dict[str, _Run]) -> dict[str, dict[str, Any]]:
    """The screening rows of every run laid into the case (the combined database holds no
    findings), newest run's lines first for each picture."""
    out: dict[str, dict[str, Any]] = {}
    for run in reversed(list(runs.values())):
        if not (run.dir / SQLITE_NAME).is_file():
            continue
        con = _connect(run.dir / SQLITE_NAME)
        try:
            for sha, s in screening(con).items():
                have = out.setdefault(sha, {"flag": None, "why": [], "lines": []})
                have["lines"] += [x for x in s["lines"] if x not in have["lines"]]
                have["why"] += [x for x in s["why"] if x not in have["why"]]
                if s["flag"] is not None:
                    have["flag"] = max(s["flag"], have["flag"] or 0)
        finally:
            con.close()
    return out


def split(data: dict[str, Any]) -> list[list[list[Any]]]:
    """Move ``data["rows"]`` into parts; ``data`` keeps the counts, the owner and extension
    choices, and for each part how many rows of each category it holds."""
    rows, part_rows = data.pop("rows"), PART_ROWS
    cats_i, owner_i, ext_i = (FIELDS.index(f) for f in ("cats", "owner", "ext"))
    parts = [rows[i : i + part_rows] for i in range(0, len(rows), part_rows)]
    counts: dict[str, int] = {}
    index = []
    for part in parts:
        here: dict[str, int] = {}
        for r in part:
            for c in r[cats_i]:
                here[c] = here.get(c, 0) + 1
        for c, n in here.items():
            counts[c] = counts.get(c, 0) + n
        index.append(here)
    data.update(
        rows_on_page=len(rows),
        counts=counts,
        parts=index,
        owners=sorted({str(r[owner_i]) for r in rows if r[owner_i]}),
        exts=sorted({str(r[ext_i]) for r in rows if r[ext_i]}),
    )
    return parts


def part_name(n: int) -> str:
    return f"{DATA_DIR}/part-{n:04d}.js"


def _write_parts(
    review: Path, parts: list[list[list[Any]]], texts: textindex.PageIndex | None = None
) -> None:
    """Write the parts (and the text search's, task 4L.3) to a new folder, then put it in place
    of the old one."""
    new = review / f".{DATA_DIR}.new"
    old = review / f".{DATA_DIR}.old"
    for d in (new, old):
        if d.exists():
            shutil.rmtree(d)
    new.mkdir()
    for n, part in enumerate(parts):
        text = f"RV.part({n},{_json_for_script(part)});\n"
        (review / part_name(n).replace(DATA_DIR, new.name, 1)).write_text(text, encoding="utf-8")
    if texts is not None:
        for key, words in texts.shards.items():
            body = f"RV.ix({_json_for_script(key)},{_json_for_script(words)});\n"
            (new / f"ix-{key}.js").write_text(body, encoding="utf-8")
        for n, part in enumerate(texts.parts):
            body = f"RV.tx({n},{_json_for_script(part)});\n"
            (new / f"tx-{n:04d}.js").write_text(body, encoding="utf-8")
    cur = review / DATA_DIR
    if cur.exists():
        cur.rename(old)
    new.rename(cur)
    if old.exists():
        shutil.rmtree(old)


def _json_for_script(doc: Any) -> str:
    """JSON safe inside a ``<script type="application/json">`` element."""
    text = json.dumps(doc, ensure_ascii=True, separators=(",", ":"), sort_keys=False)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def _write(review: Path, data: dict[str, Any], title: str) -> Path:
    parts = split(data)
    texts: textindex.PageIndex | None = data.pop("_texts", None)
    if texts is not None:
        data["texts"] = {
            "docs": texts.docs,
            "keys": sorted(texts.shards),
            "left_out": texts.left_out,
        }
    review.mkdir(parents=True, exist_ok=True)
    _write_parts(review, parts, texts)
    page = PAGE.replace("__TITLE__", html.escape(title))
    page = page.replace("__DATA__", _json_for_script(data))
    out = review / REVIEW_NAME
    tmp = out.with_name(f".{REVIEW_NAME}.tmp")
    tmp.write_text(page, encoding="utf-8")
    tmp.replace(out)
    return out


def build(run_dir: str | Path, *, hash_pending: bool = False) -> Path:
    """Write the review page for ``run_dir`` and return its path. ``hash_pending`` (task 4J.6):
    the steps are done and the drive is still being hashed, so the run is not signed yet."""
    run = Path(run_dir).resolve()
    review = review_dir(run)
    data = collect(run, review)
    data.update(run=run.name, case=run.parent.name, built=timeutil.iso(), pending=hash_pending)
    try:
        doc = json.loads((run / "run.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        doc = {}
    data["inputs_from"] = sorted(
        {str(x.get("run_id")) for x in (doc.get("inputs_from") or []) if isinstance(x, dict)}
    )
    return _write(review, data, f"Review {run.parent.name} {run.name}")


def build_case(case_dir: str | Path, db: Path) -> Path:
    """Task 4K.5: write ``review/<case>/review.html`` from the case's combined database."""
    case = Path(case_dir).resolve()
    review = db.parent
    data = collect_case(case, review, db)
    data.update(run="", case=case.name, built=timeutil.iso(), pending=False)
    return _write(review, data, f"Review case {case.name}")


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy"
 content="default-src 'none'; img-src file:; style-src 'unsafe-inline';
 script-src 'unsafe-inline' 'self' file:">
<title>__TITLE__</title>
<style>
:root{--bg:#f6f6f4;--fg:#1d1d1b;--muted:#6b6b66;--line:#d9d9d4;--accent:#2b5c8a;--tile:#c9c9c3}
@media (prefers-color-scheme:dark){:root{--bg:#1c1c1b;--fg:#e9e9e4;--muted:#a3a39c;--line:#3a3a37;
--accent:#8db7e0;--tile:#4a4a46}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.4 system-ui,sans-serif;display:grid;grid-template-columns:220px 1fr 340px;
height:100vh}
nav,aside{border-right:1px solid var(--line);overflow:auto;padding:12px}
aside{border-right:0;border-left:1px solid var(--line)}
main{overflow:auto;padding:12px}
nav button{display:flex;justify-content:space-between;width:100%;border:0;background:none;
color:inherit;padding:6px 8px;border-radius:6px;cursor:pointer;text-align:left;font:inherit}
nav button.on{background:var(--accent);color:var(--bg)}
.bar{display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px}
.bar input[type=search]{flex:1;min-width:180px;padding:6px}
.muted{color:var(--muted)}.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));
gap:8px}.tile{border:1px solid var(--line);border-radius:6px;overflow:hidden;cursor:pointer;
background:var(--bg)}.tile img{width:100%;height:130px;object-fit:contain;display:block;
background:#0001}.tile .ph{height:130px;background:var(--tile);display:flex;align-items:center;
justify-content:center;text-align:center;padding:8px;font-size:12px}
.tile .cap{font-size:12px;padding:4px 6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid var(--line);padding:4px 6px;
text-align:left;vertical-align:top}tr.row{cursor:pointer}tr.row:hover{background:#0000000d}
.sel{outline:2px solid var(--accent)}.hit{border-bottom:1px solid var(--line);padding:6px 0;
cursor:pointer}.hit:hover{background:#0000000d}.hit .pas{white-space:pre-wrap;word-break:break-word}
mark{background:#f2d675;color:#1d1d1b}dl{margin:0}dt{font-weight:600;margin-top:8px}
dd{margin:0;word-break:break-all}.ai{border-left:3px solid var(--accent);padding-left:6px;
word-break:normal;overflow-wrap:anywhere}
</style></head><body>
<nav><h3>Categories</h3><div id="cats"></div><p class="muted" id="about"></p></nav>
<main><div class="bar" id="tbar" hidden><input type="search" id="tq"
 placeholder="Search inside documents and transcripts"></div>
<div class="bar"><input type="search" id="q" placeholder="Search path or name">
<label><input type="checkbox" id="del"> Deleted only</label>
<select id="owner"><option value="">Any owner</option></select>
<select id="ext"><option value="">Any extension</option></select>
<select id="view"><option value="auto">Grid for pictures</option><option value="list">List</option>
</select></div><p class="muted" id="count"></p><div id="out"></div>
<p><button id="more" hidden>Show more</button></p></main>
<aside><h3>Details</h3><div id="det" class="muted">Pick a file to see its details.</div></aside>
<script type="application/json" id="data">__DATA__</script>
<script>
"use strict";
const D=JSON.parse(document.getElementById("data").textContent);
const F={};D.fields.forEach((f,i)=>F[f]=i);
const g=(r,f)=>r[F[f]];
const el=(t,txt,cls)=>{const e=document.createElement(t);if(txt!==undefined&&txt!==null)
e.textContent=String(txt);if(cls)e.className=cls;return e;};
let cat="all",shown=0,list=[],gen=0;const PAGE=300;
// The file list is in parts beside the page (review-data/part-NNNN.js), each calling RV.part.
const P=[];window.RV={part:(n,rows)=>{P[n]=rows;}};
const partFile=n=>`review-data/part-${String(n).padStart(4,"0")}.js`;
function load(n){if(P[n])return Promise.resolve(P[n]);return new Promise((ok,bad)=>{
 const s=document.createElement("script");s.onload=()=>P[n]?ok(P[n]):bad(new Error(partFile(n)));
 s.onerror=()=>bad(new Error(partFile(n)));s.src=partFile(n);document.head.append(s);});}
const catBox=document.getElementById("cats");
for(const [key,label] of D.categories){const b=el("button");b.append(el("span",label),
el("span",D.counts[key]||0));b.dataset.cat=key;b.onclick=()=>{cat=key;render();};catBox.append(b);}
const about=[D.runs?`Case ${D.case}: its ${D.runs.length} runs laid together, each step's
latest result. Built ${D.built}.`:`Case ${D.case}, run ${D.run}. Built ${D.built}.`,
"Pictures are shown only when screening cleared them and their kept copy is in the run's "+
"signed list with its recorded hash."];
if(D.pending)about.push("The drive is still being hashed: pictures and kept copies are shown "+
"once the run is signed. Open this page again from AIRLOCK results then.");
else if(!D.signed)about.push("The run's signed list does not verify, so no picture is shown.");
if(D.inputs_from&&D.inputs_from.length)about.push("This run used the file list of run "+
D.inputs_from.join(", ")+", so the files it found something about are listed with it on the "+
"case's review page (Review everything the case holds, on the case page), not here.");
if(D.left_out)about.push(`${D.left_out} of ${D.total} files are left out of this page; `+
"all are in case.sqlite (v_files).");
document.getElementById("about").textContent=about.join(" ");
const fill=(id,vals)=>{const s=document.getElementById(id);vals.forEach(v=>{const o=el("option",v);
o.value=v;s.append(o);});};
fill("owner",D.owners);fill("ext",D.exts);
for(const id of ["q","del","owner","ext","view","tq"])document.getElementById(id).oninput=render;
document.getElementById("more").onclick=()=>draw(shown+PAGE);
const count=(more)=>{document.getElementById("count").textContent=`${list.length} files`+more;};
async function render(){
 const my=++gen;
 for(const b of catBox.children)b.classList.toggle("on",b.dataset.cat===cat);
 const tq=document.getElementById("tq").value;
 if(tq.trim())return textSearch(tq,my);
 const q=document.getElementById("q").value.toLowerCase(),
 del=document.getElementById("del").checked,
 own=document.getElementById("owner").value,ext=document.getElementById("ext").value;
 const keep=r=>g(r,"cats").includes(cat)&&(!del||g(r,"deleted"))&&(!own||g(r,"owner")===own)
 &&(!ext||g(r,"ext")===ext)&&(!q||String(g(r,"path")||"").toLowerCase().includes(q)||
 String(g(r,"name")||"").toLowerCase().includes(q));
 list=[];start();
 const need=D.parts.map((c,i)=>c[cat]?i:-1).filter(i=>i>=0);
 let done=0;
 count(need.length?` (loading the list, 0 of ${need.length} parts)`:"");
 for(const n of need){
  let rows;
  try{rows=await load(n);}catch(e){if(my===gen)count(` so far: ${e.message} could not be loaded, `+
   "so the list is not complete. Every file is in case.sqlite (v_files).");return;}
  if(my!==gen)return;
  for(const r of rows)if(keep(r))list.push(r);
  done++;
  count(done<need.length?` so far (loading the list, ${done} of ${need.length} parts)`:"");
  draw(Math.max(shown,PAGE));}}
function grid(){const v=document.getElementById("view").value;return v!=="list"&&
 (cat==="pictures"||cat==="thumbs");}
function start(){const out=document.getElementById("out");out.replaceChildren();shown=0;
 out.append(grid()?el("div",null,"grid"):table());document.getElementById("more").hidden=true;}
function draw(upTo){const out=document.getElementById("out");
 const box=grid()?out.firstChild:out.querySelector("tbody");
 for(const r of list.slice(shown,upTo))box.append(grid()?tile(r):line(r));
 shown=Math.min(list.length,Math.max(shown,upTo));
 document.getElementById("more").hidden=shown>=list.length;}
function table(){const t=el("table"),h=el("tr");for(const c of ["Name","Path","Size","Modified",
 "Owner","Deleted"])h.append(el("th",c));const th=el("thead");th.append(h);
 t.append(th,el("tbody"));return t;}
function line(r){const tr=el("tr",null,"row");for(const v of [g(r,"name"),g(r,"path"),g(r,"size"),
 g(r,"modified"),g(r,"owner"),g(r,"deleted")?"yes":""])tr.append(el("td",v));
 tr.onclick=()=>detail(r,tr);return tr;}
function tile(r){const d=el("div",null,"tile");
 if(g(r,"pic")==="shown"&&g(r,"src")){const i=el("img");i.loading="lazy";i.decoding="async";
 i.alt="";i.src=g(r,"src");d.append(i);}
 else{const p=el("div",null,"ph"),why=g(r,"why")||g(r,"labels");
 p.textContent=(g(r,"note")||"Not shown")+(why?` (${why})`:"");d.append(p);}
 d.append(el("div",g(r,"name")||g(r,"path"),"cap"));d.onclick=()=>detail(r,d);return d;}
let last=null;
function detail(r,node){if(last)last.classList.remove("sel");node.classList.add("sel");last=node;
 const det=document.getElementById("det");det.className="";det.replaceChildren();const dl=el("dl");
 const add=(k,v)=>{if(v===null||v===undefined||v==="")return;dl.append(el("dt",k),el("dd",v));};
 add("Name",g(r,"name"));add("Path",g(r,"path"));add("Kind",g(r,"kind"));
 add("Size (bytes)",g(r,"size"));
 add("Deleted",g(r,"deleted")?"yes":g(r,"deleted")===0?"no":"");add("Created",g(r,"created"));
 add("Modified",g(r,"modified"));add("Accessed",g(r,"accessed"));
 add("Metadata changed",g(r,"changed"));
 add("Owner account",g(r,"owner"));add("Owner SID",g(r,"owner_sid"));add("SHA-256",g(r,"sha256"));
 add("MD5",g(r,"md5"));add("Hash-set result",g(r,"hash_result"));add("Hash sets",g(r,"hash_sets"));
 add("Screening",g(r,"flag")===1?`flagged (${g(r,"why")||g(r,"labels")||""})`:
 g(r,"flag")===0?"cleared":"");
 const sc=g(r,"screening")||[];
 if(sc.length){dl.append(el("dt","Screening scores (AI-generated, triage, not evidence)"));
 const dd=el("dd",null,"ai");for(const line of sc)dd.append(el("div",line));
 dd.append(el("div",D.screen_note,"muted"));dl.append(dd);}
 add("Picture",g(r,"note"));
 if(g(r,"ai")){dl.append(el("dt","AI-generated description (triage, not evidence)"));
 const dd=el("dd",g(r,"ai"),"ai");dl.append(dd);add("Model SHA-256",g(r,"ai_model"));
 add("From finding",g(r,"ai_finding"));}
 add("Where on the drive",g(r,"where"));
 if(g(r,"copy")){const a=el("a","Open the kept copy");a.href=g(r,"copy");
 dl.append(el("dt","Kept copy"));const dd=el("dd");
 dd.append(a,el("div",g(r,"copy_note"),"muted"));dl.append(dd);}
 else add("Kept copy",g(r,"copy_note"));
 if(g(r,"kind")!=="thumbnail")add("Open the file",D.open_hint);
 add("From runs",g(r,"runs"));add("Finding IDs",g(r,"findings"));det.append(dl);}
// Task 4L.3: the text search. ix-<hex>.js: words starting with those two characters, each with
// the numbers of the texts it is in; tx-NNNN.js: the texts. Both are loaded only when needed.
const T=D.texts||{docs:[],keys:[],left_out:0};const IX={},TX=[];
RV.ix=(k,m)=>{IX[k]=m;};RV.tx=(n,rows)=>{TX[n]=new Map(rows);};
const TKEYS=new Set(T.keys);const WORD=/[\p{L}\p{N}_]+/gu;
if(T.docs.length){document.getElementById("tbar").hidden=false;
 if(T.left_out)about.push(`${T.left_out} texts are past the search's size limit and not `+
 "searched here; every text is in case.sqlite (texts_fts).");
 document.getElementById("about").textContent=about.join(" ");}
const hexKey=w=>Array.from(new TextEncoder().encode(Array.from(w).slice(0,2).join("")))
 .map(b=>b.toString(16).padStart(2,"0")).join("");
function need(file,ready){if(ready())return Promise.resolve();return new Promise((ok,bad)=>{
 const s=document.createElement("script");s.onload=()=>ready()?ok():bad(new Error(file));
 s.onerror=()=>bad(new Error(file));s.src=`review-data/${file}`;document.head.append(s);});}
const esc=w=>w.replace(/[.*+?^${}()|[\]\\]/g,"\\$&");
async function textSearch(q,my){
 const out=document.getElementById("out");out.replaceChildren();shown=0;
 document.getElementById("more").hidden=true;const cnt=document.getElementById("count");
 const terms=[...new Set((q.toLowerCase().match(WORD)||[]).filter(w=>w.length>=2))];
 if(!terms.length){cnt.textContent="Type a word of two letters or more.";return;}
 let hits=null;
 try{for(const t of terms){const k=hexKey(t);
  if(!TKEYS.has(k)){hits=[];break;}
  await need(`ix-${k}.js`,()=>IX[k]);if(my!==gen)return;
  const here=new Set();for(const w in IX[k])if(w.startsWith(t))for(const n of IX[k][w])here.add(n);
  hits=hits===null?[...here]:hits.filter(n=>here.has(n));}}
 catch(e){cnt.textContent=`${e.message} could not be loaded; every text is in case.sqlite `+
  "(texts_fts).";return;}
 hits.sort((a,b)=>a-b);
 cnt.textContent=`${hits.length} texts contain every word`+(hits.length>PAGE?
  ` (the first ${PAGE} are listed)`:"")+". Transcripts and pages read by the model are "+
  "AI-generated: triage, not evidence.";
 const re=new RegExp(terms.map(esc).join("|"),"iu"),all=new RegExp(re.source,"giu");
 for(const n of hits.slice(0,PAGE)){const [fid,path,kind,part]=T.docs[n];
  try{await need(`tx-${String(part).padStart(4,"0")}.js`,()=>TX[part]);}catch(e){continue;}
  if(my!==gen)return;
  const text=TX[part].get(n)||"",m=re.exec(text),at=m?m.index:0;
  const from=Math.max(0,at-100),to=Math.min(text.length,at+200);
  const pas=el("div",null,"pas"),bit=text.slice(from,to);let i=0;
  if(from)pas.append("\u2026");
  for(const x of bit.matchAll(all)){pas.append(bit.slice(i,x.index),el("mark",x[0]));
   i=x.index+x[0].length;}
  pas.append(bit.slice(i));if(to<text.length)pas.append("\u2026");
  const d=el("div",null,"hit");d.append(el("div",path),el("div",kind,"muted"),pas);
  d.onclick=()=>{location.hash="#"+fid;};out.append(d);}}
render();
const FID=/^#((?:R-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}\/)?F-[0-9]{6,})$/;
async function jump(){const m=FID.exec(location.hash);if(!m)return;const id=m[1];
 const has=r=>String(g(r,"findings")||"").split(/[ ,]+/).includes(id)||g(r,"ai_finding")===id;
 const det=document.getElementById("det");
 for(let n=0;n<D.parts.length;n++){let rows;try{rows=await load(n);}catch(e){break;}
  const r=rows.find(has);if(r){detail(r,el("div"));return;}}
 det.className="";det.replaceChildren(el("p",`${id} is not one of the files on this page. `+
 "It is in findings.jsonl and the case database (AIRLOCK ask the database)."));}
window.addEventListener("hashchange",jump);jump();
</script></body></html>
"""
