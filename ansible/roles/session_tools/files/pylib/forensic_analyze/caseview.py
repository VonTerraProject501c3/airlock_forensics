"""The case's results together (task 4K.5): its runs laid one over another.

A case builds up over runs (decision log 2026-12-02): the file list and the Recycle Bin in one,
the pictures in the next. ``build(case_dir)`` writes ``<output>/review/<case>/case.sqlite``
(beside the case page, outside every signed run folder) with one ``files`` table over all of them:

* each step's findings come from the run holding that step's latest result on that drive (the
  case record, 4K.1), so a step done again replaces the earlier run's rows for that step and a
  step done once stays as it was;
* the ``files`` table is then made by the same SQL as each run's own (``export_sqlite``), so a
  later run's screening of a picture lands on the file the earlier run listed, even though that
  later run, reusing the file list (4K.4), has no file rows of its own;
* every finding ID carries its run (``R-.../F-000001``), and a file's ``evidence_id`` is the one
  the drive's first laid-on run used.

The findings themselves are not copied into the combined database: each run's ``case.sqlite``
keeps them, so the combined one holds only the files, the accounts, and the ``layers`` table
listing every run with the steps it gives or why it gives none.

A run is laid on only when the case record uses it (complete, ``run.json`` verifies), its
``findings.jsonl`` verifies against its signed list, and its per-step row counts add up to that
file's rows (fail closed). Nothing is analysed again. A case with fewer than two such runs gets
no combined database: its one run's pages are the case's results.
"""

from __future__ import annotations

import contextlib
import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from airlock_common import jsonio
from forensic_analyze import (
    case_accounts,
    casepage,
    caserecord,
    export_sqlite,
    findings,
    review,
    signing,
    textindex,
)

CASE_DB = export_sqlite.SQLITE_NAME
SCHEMA = 1


def db_path(case_dir: str | Path) -> Path:
    return casepage.page_path(Path(case_dir)).parent / CASE_DB


def _steps_in_order(doc: dict[str, Any]) -> list[dict[str, Any]]:
    """The run's steps in the order their rows are in ``findings.jsonl`` (the runner merges
    the steps that ended ok or skipped, by their ``order``)."""
    mods = [m for m in doc.get("modules") or [] if m.get("status") in ("ok", "skipped")]
    return sorted(mods, key=lambda m: int(m.get("order", 1000)))


def layers(case_dir: Path, record: dict[str, Any]) -> list[dict[str, Any]]:
    """Every run of the case, oldest first: ``layer`` true when it is laid on, ``steps`` the
    steps whose rows it gives, ``why`` when it gives none. A step's rows come from the newest
    run in which it ended ok (else the newest in which it was skipped); a step that failed
    leaves the earlier result in place."""
    docs: dict[str, dict[str, Any]] = {}
    latest: dict[tuple[str, str], tuple[int, str]] = {}
    for r in record.get("runs") or []:
        if not r.get("used"):
            continue
        doc = jsonio.load_json(case_dir / r["run_id"] / caserecord.RUN_JSON)
        docs[r["run_id"]] = doc
        for m in _steps_in_order(doc):
            rank = 1 if m.get("status") == "ok" else 0
            key = (str(r.get("drive")), m["name"])
            if rank >= latest.get(key, (-1, ""))[0]:
                latest[key] = (rank, r["run_id"])
    out = []
    for r in record.get("runs") or []:
        x: dict[str, Any] = {"run_id": r["run_id"], "drive": r.get("drive"), "layer": False}
        x.update(steps=[], why="", counts=[])
        out.append(x)
        if r["run_id"] not in docs:
            x["why"] = f"not used by the case: {r.get('not_used')}"
            continue
        doc = docs[r["run_id"]]
        steps = _steps_in_order(doc)
        mine = [
            m["name"]
            for m in steps
            if latest.get((str(x["drive"]), m["name"]), (0, ""))[1] == x["run_id"]
        ]
        rows = int((doc.get("findings") or {}).get("rows") or 0)
        problems = signing.verify_files(case_dir / r["run_id"], [findings.FINDINGS_NAME])
        if problems:
            x["why"] = "; ".join(problems)
        elif sum(int(m.get("findings") or 0) for m in steps) != rows:
            x["why"] = "its rows cannot be told apart by step (the counts do not add up)"
        elif not mine:
            x["why"] = "every step it ran has a later result"
        else:
            x.update(layer=True, steps=mine)
            x["counts"] = [(m["name"], int(m.get("findings") or 0)) for m in steps]
    return out


def step_rows(case_dir: Path, x: dict[str, Any]) -> Iterator[tuple[str, dict[str, Any]]]:
    """Every row of a laid-on run (``layers``), with the step it came from, in file order."""
    spans: list[tuple[int, str]] = []  # (end row, step), in file order
    at = 0
    for name, n in x["counts"]:
        at += n
        spans.append((at, name))
    i = 0
    for n, row in enumerate(
        findings.iter_findings(case_dir / x["run_id"] / findings.FINDINGS_NAME)
    ):
        while n >= spans[i][0]:
            i += 1
        yield spans[i][1], row


def _rows(case_dir: Path, lay: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """The laid-on rows: each run's rows of the steps it gives, IDs carrying the run."""
    evidence: dict[str, str] = {}
    for x in lay:
        if not x["layer"]:
            continue
        take = set(x["steps"])
        for n, (step, row) in enumerate(step_rows(case_dir, x)):
            if step not in take:
                continue
            errors = findings.validate_row(row)
            if errors:
                where = f"{case_dir / x['run_id'] / findings.FINDINGS_NAME} row {n + 1}"
                raise findings.SchemaError(errors, where=where)
            ev = evidence.setdefault(x["drive"], str(row.get("evidence_id") or ""))
            yield {**row, "finding_id": f"{x['run_id']}/{row['finding_id']}", "evidence_id": ev}


def build(case_dir: str | Path, record: dict[str, Any] | None = None) -> Path | None:
    """Write the combined ``case.sqlite`` of ``case_dir``; None (and no file) when fewer than
    two runs can be laid on."""
    case = Path(case_dir).resolve()
    rec = record if record is not None else caserecord.build(case)
    out = db_path(case)
    lay = layers(case, rec)
    on = [x for x in lay if x["layer"]]
    if len(on) < 2:
        out.unlink(missing_ok=True)
        return None
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{CASE_DB}.tmp")
    tmp.unlink(missing_ok=True)
    cols = export_sqlite.columns()
    names = [c[0] for c in cols]
    quoted = ", ".join(f'"{n}"' for n in names)
    marks = ", ".join("?" for _ in names)
    insert = f"INSERT INTO src.findings ({quoted}) VALUES ({marks})"  # noqa: S608 - schema names
    with tempfile.TemporaryDirectory(prefix=".case-layers.", dir=out.parent) as scratch:
        con = sqlite3.connect(tmp, isolation_level=None)
        try:
            con.execute("PRAGMA journal_mode = OFF")
            con.execute("PRAGMA synchronous = OFF")
            con.execute(f"PRAGMA application_id = {export_sqlite.APPLICATION_ID}")
            # The rows go to a scratch database the files SQL reads as ``findings``; only the
            # files, accounts and layers are kept.
            con.execute("ATTACH DATABASE ? AS src", (str(Path(scratch) / "findings.sqlite"),))
            con.execute("PRAGMA src.journal_mode = OFF")
            con.execute("BEGIN")
            table = export_sqlite._create_sql()[0]
            con.execute(table.replace("CREATE TABLE findings", "CREATE TABLE src.findings", 1))
            batch: list[tuple[Any, ...]] = []
            for row in _rows(case, lay):
                batch.append(tuple(export_sqlite._value(row.get(n), t) for n, _, t in cols))
                if len(batch) >= 5000:
                    con.executemany(insert, batch)
                    batch.clear()
            if batch:
                con.executemany(insert, batch)
            con.execute(export_sqlite._FILES_TABLE)
            con.execute("CREATE VIEW v_files AS SELECT * FROM files ORDER BY file_id")
            export_sqlite._case_tables(con, case_accounts.build(case / on[-1]["run_id"]))
            export_sqlite._build_files(con)
            con.execute(
                "CREATE TABLE layers (run_id TEXT PRIMARY KEY, drive TEXT, "
                "layer INTEGER NOT NULL, steps TEXT NOT NULL, why TEXT NOT NULL)"
            )
            con.executemany(
                "INSERT INTO layers VALUES (?, ?, ?, ?, ?)",
                [
                    (x["run_id"], x["drive"], int(x["layer"]), " ".join(x["steps"]), x["why"])
                    for x in lay
                ],
            )
            con.execute("CREATE TABLE export_info (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
            texts_info = textindex.write_sql(
                con, _rows(case, lay), lambda fid: case / fid.split("/", 1)[0]
            )
            con.executemany(
                "INSERT INTO export_info VALUES (?, ?)",
                [
                    ("case_id", case.name),
                    ("kind", "case layers"),
                    ("schema", str(SCHEMA)),
                    *sorted(texts_info.items()),
                ],
            )
            con.execute("COMMIT")
            con.execute("DETACH DATABASE src")
        finally:
            con.close()
    tmp.replace(out)
    return out


def build_all(case_dir: str | Path, record: dict[str, Any] | None = None) -> Path | None:
    """The combined database and its review page (``review/<case>/review.html``); with fewer
    than two runs to lay on, neither (an older pair is removed)."""
    case = Path(case_dir).resolve()
    db = build(case, record)
    page = db_path(case).parent / review.REVIEW_NAME
    if db is None:
        page.unlink(missing_ok=True)
        shutil.rmtree(page.parent / review.DATA_DIR, ignore_errors=True)
        return None
    return review.build_case(case, db)


def layer_runs(db: Path) -> list[str]:
    """The runs laid on, oldest first."""
    with contextlib.closing(sqlite3.connect(f"file:{db}?mode=ro", uri=True)) as con:
        return [r[0] for r in con.execute("SELECT run_id FROM layers WHERE layer ORDER BY rowid")]
