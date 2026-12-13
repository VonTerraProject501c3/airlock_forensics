"""Searching the text a run extracted (task 4L.3).

The text comes from the run's rows: each document's extracted text (``document_text``, read
whole from the file its ``source_record`` names, ``modules/documents/text/``), each transcript
(``ai_audio_transcript``, from ``modules/<step>/transcripts/``) and each scanned page the model
read (``ai_document_ocr``). Transcripts and pages read by the model are AI-generated and say so
wherever they are shown.

Two indexes are made from it, outside the signed run folder or inside its database:

* ``texts`` and the FTS5 table ``texts_fts`` in ``case.sqlite`` (the run's and the case's), for
  ``SELECT t.path, snippet(texts_fts, 0, '[', ']', '...', 12) FROM texts_fts JOIN texts t ON
  t.text_id = texts_fts.rowid WHERE texts_fts MATCH 'walnut cabinet'``;
* the review page's word index (:func:`page_index`): words to text numbers, split by each word's
  first two characters into small script files the page loads only when a search needs them,
  and the texts themselves in parts, loaded only to show the passage around a hit.

Words are runs of letters, digits and underscores (Python ``\\w``, the page's
``[\\p{L}\\p{N}_]``), lower-cased, 2 to 40 characters. Text from evidence is data: the page puts
it in the document only as text, never as markup.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

KINDS = {
    "document_text": "document text",
    "ai_audio_transcript": "transcript (AI-generated, triage, not evidence)",
    "ai_document_ocr": "scanned page read by the model (AI-generated, triage, not evidence)",
}
MAX_TEXT_CHARS = 8 * 1024 * 1024  # one text, as the documents step keeps it
MAX_TOTAL_CHARS = 512 * 1024 * 1024  # all texts of a run or a case
MIN_WORD, MAX_WORD = 2, 40
WORD = re.compile(r"\w+")
PART_CHARS = 1024 * 1024
SQL = (
    "CREATE TABLE texts (text_id INTEGER PRIMARY KEY, finding_id TEXT NOT NULL, path TEXT, "
    "kind TEXT NOT NULL, text TEXT NOT NULL)",
    "CREATE INDEX idx_texts_finding ON texts (finding_id)",
)
FTS_SQL = (
    "CREATE VIRTUAL TABLE texts_fts USING fts5(text, content='texts', content_rowid='text_id', "
    "tokenize='unicode61 remove_diacritics 2')",
    "INSERT INTO texts_fts(texts_fts) VALUES ('rebuild')",
)


@dataclass
class Text:
    finding_id: str
    path: str
    kind: str  # a key of KINDS
    text: str


def _read(run_dir: Path, record: str) -> str | None:
    """The file a ``source_record`` names, when it is inside ``run_dir``'s modules folder."""
    rel = record.split("#", 1)[0]
    if not rel.startswith("modules/"):
        return None
    p = (run_dir / rel).resolve()
    try:
        p.relative_to((run_dir / "modules").resolve())
        with open(p, encoding="utf-8", errors="replace") as fh:
            return fh.read(MAX_TEXT_CHARS)
    except (ValueError, OSError):
        return None


def from_rows(
    rows: Iterable[dict[str, Any]],
    run_of: Callable[[str], Path | None],
    stats: dict[str, int] | None = None,
) -> Iterator[Text]:
    """The texts of ``rows`` (findings rows, IDs plain or ``R-.../F-...``); ``run_of`` gives the
    run folder a finding ID's files are in. Texts past :data:`MAX_TOTAL_CHARS` are left out and
    counted in ``stats["left_out"]``."""
    total = 0
    stats = stats if stats is not None else {}
    stats.setdefault("left_out", 0)
    for row in rows:
        kind = str(row.get("artifact_type") or "")
        if kind not in KINDS:
            continue
        fid = str(row.get("finding_id") or "")
        text = None
        record = str(row.get("source_record") or "")
        run = run_of(fid)
        if record and run is not None:
            text = _read(run, record)
        if text is None:
            text = str(row.get("text") or "")
        text = text[:MAX_TEXT_CHARS]
        if not text.strip() or (kind == "ai_document_ocr" and text.strip().upper() == "EMPTY"):
            continue  # nothing to search, or the model's "no text on this page"
        if total + len(text) > MAX_TOTAL_CHARS:
            stats["left_out"] += 1
            continue
        total += len(text)
        yield Text(fid, str(row.get("path") or ""), kind, text)


def words(text: str) -> set[str]:
    return {
        w
        for w in (m.group(0).lower() for m in WORD.finditer(text))
        if MIN_WORD <= len(w) <= MAX_WORD
    }


def write_sql(
    con: sqlite3.Connection, rows: Iterable[dict[str, Any]], run_of: Callable[[str], Path | None]
) -> dict[str, str]:
    """Fill ``texts`` and ``texts_fts`` from findings ``rows`` (inside the caller's
    transaction); the ``export_info`` entries saying what was done."""
    stats: dict[str, int] = {}
    texts = from_rows(rows, run_of, stats)
    for stmt in SQL:
        con.execute(stmt)
    n = 0
    batch: list[tuple[Any, ...]] = []
    for t in texts:
        n += 1
        batch.append((n, t.finding_id, t.path, t.kind, t.text))
        if len(batch) >= 500:
            con.executemany("INSERT INTO texts VALUES (?, ?, ?, ?, ?)", batch)
            batch.clear()
    if batch:
        con.executemany("INSERT INTO texts VALUES (?, ?, ?, ?, ?)", batch)
    try:
        for stmt in FTS_SQL:
            con.execute(stmt)
        fts = "fts5"
    except sqlite3.OperationalError as exc:  # an SQLite built without FTS5
        fts = f"unavailable: {exc}"
    return {"texts": str(n), "texts_fts": fts, "texts_left_out": str(stats["left_out"])}


def read_sql(con: sqlite3.Connection) -> Iterator[Text]:
    """The texts of a database :func:`write_sql` filled (none from an older database)."""
    if not con.execute("SELECT 1 FROM sqlite_master WHERE name = 'texts'").fetchone():
        return
    for fid, path, kind, text in con.execute(
        "SELECT finding_id, path, kind, text FROM texts ORDER BY text_id"
    ):
        if kind in KINDS:
            yield Text(str(fid), str(path or ""), str(kind), str(text))


@dataclass
class PageIndex:
    docs: list[list[Any]]  # [finding_id, path, kind label, part number] per text number
    shards: dict[str, dict[str, list[int]]]  # shard key -> word -> text numbers
    parts: list[list[list[Any]]]  # [[text number, text], ...] per part
    left_out: int = 0


def shard_key(word: str) -> str:
    """Hex of the UTF-8 of the word's first two characters (the page computes the same)."""
    return "".join(word[:2]).encode("utf-8").hex()


def page_index(texts: Iterable[Text]) -> PageIndex:
    out = PageIndex([], {}, [])
    part: list[list[Any]] = []
    size = 0
    for t in texts:
        n = len(out.docs)
        for w in words(t.text):
            out.shards.setdefault(shard_key(w), {}).setdefault(w, []).append(n)
        if part and size + len(t.text) > PART_CHARS:
            out.parts.append(part)
            part, size = [], 0
        part.append([n, t.text])
        size += len(t.text)
        out.docs.append([t.finding_id, t.path, KINDS[t.kind], len(out.parts)])
    if part:
        out.parts.append(part)
    return out
