"""``case.sqlite``: the findings as one SQLite table plus ready-made views (4D.5).

Built only from ``findings.jsonl``. One table ``findings`` with one column per schema field
(``rowid`` order = finding order), indexes on ``datetime`` and ``category``, and eight views.
The view definitions are documented in docs/schema.md; ``VIEWS`` below is the source.

Table ``files`` (task 4H.3, read through the view ``v_files``) gathers each file's scattered
rows into one: it is filled here, once, by SQL over the ``findings`` table, so it too comes
only from ``findings.jsonl``, which stays the system of record.

The file holds no build timestamps and uses fixed PRAGMA settings, so two builds from the same
``findings.jsonl`` hold the same rows in the same order.
"""

from __future__ import annotations

import os
import re
import sqlite3
import sys
import tempfile
from pathlib import Path
from typing import Any

from airlock_common import jsonio
from forensic_analyze import case_accounts, findings, recycle_match, textindex

SQLITE_NAME = "case.sqlite"
# "AIRL" as a 32-bit integer, so `file` and other tools can tell what the database is.
APPLICATION_ID = 0x4149524C

_ORDER_TIME = "substr(datetime, 1, 19), rtrim(substr(datetime, 20), '.0Z'), rowid"

VIEWS: dict[str, str] = {
    # Fixed text from this file only; no row data is ever formatted into SQL.
    "v_timeline": f"SELECT * FROM findings WHERE datetime IS NOT NULL ORDER BY {_ORDER_TIME}",  # noqa: S608
    "v_deleted": (
        "SELECT * FROM findings WHERE allocated = 0 OR category = 'deletion' ORDER BY rowid"
    ),
    "v_recycle_bin": "SELECT * FROM findings WHERE category = 'recycle_bin' ORDER BY rowid",
    "v_media": (
        "SELECT * FROM findings WHERE category IN ('images', 'video', 'audio') ORDER BY rowid"
    ),
    "v_hash_hits": (
        "SELECT * FROM findings WHERE category IN ('case_hash', 'malware', 'hash') ORDER BY rowid"
    ),
    # Media screening results only: a hash or malware hit also has a label and a score, but
    # it is not a classifier screening result (docs/schema.md).
    "v_flags": (
        "SELECT * FROM findings WHERE category IN ('images', 'video', 'audio', 'documents') "
        "AND (substr(artifact_type, 1, 7) = 'screen_' OR artifact_type = 'carved_media_removed') "
        "AND (sensitive_flag = 1 OR (label IS NOT NULL AND score IS NOT NULL)) ORDER BY rowid"
    ),
    "v_disagreements": "SELECT * FROM findings WHERE xval_status = 'disagree' ORDER BY rowid",
    "v_files": "SELECT * FROM files ORDER BY file_id",
    # Tasks 4I.24, 4I.25: what the evidence records about accounts and their computers.
    "v_accounts": (
        "SELECT * FROM findings WHERE artifact_type IN ('account', 'computer_identity', "
        "'accounts_not_on_volume', 'account_records_unreadable', 'owner_sid_summary', "
        "'account_clue') "
        "ORDER BY rowid"
    ),
    # Task 4I.26: device history and what each account's settings record.
    "v_activity": (
        "SELECT * FROM findings WHERE artifact_type IN ('usb_device', 'usb_device_time', "
        "'mounted_device', 'volume_identity', 'account_mountpoint', 'recent_doc', 'typed_path', "
        "'program_run', 'folder_browsed', 'activity_records_unreadable') ORDER BY rowid"
    ),
}

# A file is listed in ``files`` when a module listed it: the inventory (``file_entry``) or
# the carver (``carved_file``). Rows that only name a path (a shortcut's target, a journal
# record) add to a listed file but never make one.
_FILE_ROWS = "('file_entry', 'carved_file')"
_SCREEN_ROW = (
    "(substr(f.artifact_type, 1, 7) = 'screen_' OR f.artifact_type = 'carved_media_removed')"
)
_AI_ROW = (
    "(f.derivation = 'ai_generated' AND substr(f.artifact_type, 1, 3) = 'ai_' "
    "AND f.artifact_type != 'ai_not_described' AND f.text IS NOT NULL)"
)
_TIMES = {
    "created": "Creation Time",
    "modified": "Content Modification Time",
    "accessed": "Last Access Time",
    "metadata_changed": "Metadata Modification Time",
}
_FILES_TABLE = """CREATE TABLE files (
  file_id INTEGER PRIMARY KEY,
  evidence_id TEXT NOT NULL,
  path TEXT NOT NULL,
  filename TEXT,
  extension TEXT,
  kind TEXT NOT NULL,
  inode_ref TEXT,
  size_bytes INTEGER,
  deleted INTEGER CHECK (deleted IN (0, 1)),
  created TEXT,
  modified TEXT,
  accessed TEXT,
  metadata_changed TEXT,
  owner_sid TEXT,
  owner_account TEXT,
  owner_account_run TEXT,
  md5 TEXT,
  sha256 TEXT,
  hash_result TEXT,
  hash_sets TEXT,
  sensitive_flag INTEGER CHECK (sensitive_flag IN (0, 1)),
  flag_labels TEXT,
  ai_description TEXT,
  ai_model_id TEXT,
  ai_model_sha256 TEXT,
  ai_prompt_sha256 TEXT,
  ai_finding_id TEXT,
  finding_count INTEGER NOT NULL,
  finding_ids TEXT NOT NULL
)"""
# Fixed text from this file only; no row data is ever formatted into SQL.
_FILES_SQL = [
    # One key per listed file: evidence, path and metadata entry (without the sequence number,
    # which only some parsers report), numbered in finding order.
    "CREATE TEMP TABLE file_first AS SELECT evidence_id, path, airlock_entry(inode_ref) AS entry, "  # noqa: S608
    f"MIN(rowid) AS first FROM findings WHERE artifact_type IN {_FILE_ROWS} "
    "AND path IS NOT NULL GROUP BY 1, 2, 3",
    "CREATE TEMP TABLE file_keys (file_id INTEGER PRIMARY KEY, evidence_id TEXT, path TEXT, "
    "entry TEXT)",
    "INSERT INTO file_keys (evidence_id, path, entry) SELECT evidence_id, path, entry "
    "FROM file_first ORDER BY first",
    "CREATE INDEX temp.idx_file_keys ON file_keys (evidence_id, path)",
    # Every finding that belongs to a listed file: same evidence and path, and the same
    # metadata entry when both rows name one.
    "CREATE TEMP TABLE file_link AS SELECT k.file_id AS file_id, f.rowid AS rid FROM findings f "
    "JOIN file_keys k ON k.evidence_id = f.evidence_id AND k.path = f.path AND "
    "(f.inode_ref IS NULL OR k.entry IS NULL OR k.entry = airlock_entry(f.inode_ref))",
    "CREATE INDEX temp.idx_file_link ON file_link (file_id)",
    "CREATE TEMP TABLE file_agg AS SELECT l.file_id AS file_id, "
    "MAX(f.filename) AS filename, "
    "MAX(CASE WHEN f.artifact_type = 'carved_file' THEN 'carved' "
    "WHEN f.artifact_type != 'file_entry' THEN NULL "
    "WHEN f.message LIKE 'Directory,%' THEN 'directory' "
    "WHEN f.message LIKE 'Alternate data stream,%' THEN 'stream' ELSE 'file' END) AS kind, "
    "MAX(f.inode_ref) AS inode_ref, "
    f"COALESCE(MAX(CASE WHEN f.artifact_type IN {_FILE_ROWS} THEN f.size_bytes END), "
    "MAX(f.size_bytes)) AS size_bytes, "
    f"CASE WHEN SUM(f.artifact_type IN {_FILE_ROWS} AND f.allocated = 0) > 0 THEN 1 "
    f"WHEN SUM(f.artifact_type IN {_FILE_ROWS} AND f.allocated = 1) > 0 THEN 0 END AS deleted, "
    + "".join(
        f"MIN(CASE WHEN f.timestamp_desc = '{desc}' THEN f.datetime END) AS {name}, "
        for name, desc in _TIMES.items()
    )
    + "MAX(f.owner_sid) AS owner_sid, MAX(f.md5) AS md5, MAX(f.sha256) AS sha256, "
    "CASE WHEN SUM(f.artifact_type = 'case_hash_hit') > 0 THEN 'case_match' "
    "WHEN SUM(f.category = 'malware' AND f.artifact_type IN "
    "('hash_hit', 'clamav_hit', 'yara_hit')) > 0 THEN 'flagged' "
    "WHEN SUM(f.artifact_type = 'nsrl_known_good') > 0 THEN 'known' END AS hash_result, "
    "airlock_uniq(CASE WHEN f.category IN ('case_hash', 'malware', 'hash') "
    "THEN f.hashset_name END) AS hash_sets, "
    f"MAX(CASE WHEN {_SCREEN_ROW} THEN f.sensitive_flag END) AS sensitive_flag, "
    f"airlock_uniq(CASE WHEN {_SCREEN_ROW} AND f.sensitive_flag = 1 THEN f.label END) "
    "AS flag_labels, "
    f"MIN(CASE WHEN {_AI_ROW} THEN f.rowid END) AS ai_rid, "
    "COUNT(*) AS finding_count, airlock_ids(f.finding_id) AS finding_ids "
    "FROM file_link l JOIN findings f ON f.rowid = l.rid GROUP BY l.file_id",
    "INSERT INTO files SELECT k.file_id, k.evidence_id, k.path, a.filename, "  # noqa: S608
    "airlock_extension(a.filename, a.kind), a.kind, a.inode_ref, a.size_bytes, a.deleted, "
    + "".join(f"a.{name}, " for name in _TIMES)
    + "a.owner_sid, n.name, n.run_id, a.md5, a.sha256, a.hash_result, a.hash_sets, "
    "a.sensitive_flag, "
    "a.flag_labels, ai.text, ai.model_id, ai.model_sha256, ai.prompt_sha256, ai.finding_id, "
    "a.finding_count, a.finding_ids FROM file_keys k JOIN file_agg a ON a.file_id = k.file_id "
    "LEFT JOIN findings ai ON ai.rowid = a.ai_rid "
    "LEFT JOIN temp.account_names n ON n.owner_sid = a.owner_sid ORDER BY k.file_id",
    "CREATE INDEX idx_files_path ON files (path)",
    "CREATE INDEX idx_files_sha256 ON files (sha256)",
    "DROP TABLE temp.account_names",
    "DROP TABLE temp.file_link",
    "DROP TABLE temp.file_agg",
    "DROP TABLE temp.file_keys",
    "DROP TABLE temp.file_first",
]
_SEQUENCE = re.compile(r"^(.*[0-9?])-[0-9]+$")
_EXTENSION = re.compile(r"^[a-z0-9_+-]{1,16}$")


def _entry(inode_ref: str | None) -> str | None:
    """``v0:64-1`` and ``v0:64`` name the same metadata entry: the key drops the sequence."""
    if inode_ref is None:
        return None
    m = _SEQUENCE.match(inode_ref)
    return m.group(1) if m else inode_ref


def _extension(filename: str | None, kind: str | None) -> str | None:
    """Lower-case text after the last dot of a file's name; none for folders and odd names."""
    if not filename or kind == "directory":
        return None
    stem, dot, ext = filename.rpartition(".")
    ext = ext.lower()
    return ext if dot and stem and _EXTENSION.match(ext) else None


class _Uniq:
    """Aggregate: the distinct values, sorted, joined with ``; `` (none when there are none)."""

    def __init__(self) -> None:
        self.seen: set[str] = set()

    def step(self, value: str | None) -> None:
        if value is not None:
            self.seen.add(str(value))

    def finalize(self) -> str | None:
        return "; ".join(sorted(self.seen)) or None


class _Ids:
    """Aggregate: finding IDs in finding order, joined with a space."""

    def __init__(self) -> None:
        self.ids: list[str] = []

    def step(self, value: str) -> None:
        self.ids.append(value)

    def finalize(self) -> str:
        return " ".join(sorted(self.ids, key=lambda s: (len(s), s)))


# Task 4I.25: the case-level account table (forensic_analyze.case_accounts).
_CASE_TABLES = [
    """CREATE TABLE case_accounts (
  sid TEXT PRIMARY KEY,
  description TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('named', 'names_differ', 'not_named', 'built_in')),
  names TEXT,
  named_by_runs TEXT,
  computer_sid TEXT,
  computer_names TEXT,
  files_here INTEGER NOT NULL,
  files_other_runs INTEGER NOT NULL,
  runs TEXT NOT NULL,
  detail TEXT NOT NULL
)""",
    """CREATE TABLE case_runs (
  run_id TEXT PRIMARY KEY,
  this_run INTEGER NOT NULL CHECK (this_run IN (0, 1)),
  used INTEGER NOT NULL CHECK (used IN (0, 1)),
  reason TEXT NOT NULL,
  evidence_ids TEXT NOT NULL,
  findings_sha256 TEXT NOT NULL
)""",
    """CREATE TABLE case_devices (
  run_id TEXT NOT NULL,
  evidence_id TEXT,
  finding_id TEXT,
  computer_names TEXT,
  serial TEXT NOT NULL,
  device TEXT,
  first_install TEXT,
  last_arrival TEXT,
  last_removal TEXT,
  accounts TEXT,
  same_serial_runs TEXT,
  detail TEXT NOT NULL
)""",
    """CREATE TABLE case_volume_links (
  volume_serial TEXT NOT NULL,
  run_id TEXT NOT NULL,
  evidence_id TEXT,
  volume TEXT,
  finding_id TEXT,
  shortcut_run_id TEXT NOT NULL,
  shortcuts INTEGER NOT NULL,
  computer_names TEXT
)""",
    """CREATE TABLE case_clues (
  run_id TEXT NOT NULL,
  evidence_id TEXT,
  finding_id TEXT,
  clue TEXT NOT NULL,
  value TEXT NOT NULL,
  count INTEGER NOT NULL,
  owner_sid TEXT,
  path TEXT,
  source_record TEXT
)""",
]


def _join(values: list[str]) -> str | None:
    return "; ".join(values) if values else None


def _case_tables(con: sqlite3.Connection, table: dict[str, Any]) -> dict[str, str]:
    """Fill the case tables and the account-name map ``files.owner_account`` uses; returns the
    ``export_info`` entries that record which runs were read."""
    for stmt in _CASE_TABLES:
        con.execute(stmt)
    con.executemany(
        "INSERT INTO case_accounts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                a["sid"],
                a["description"],
                a["status"],
                _join(a["names"]),
                _join(sorted({n["run_id"] for n in a["named_by"]})),
                a["computer_sid"] or None,
                _join(a["computer_names"]),
                sum(o["files"] for o in a["owns"] if o["this_run"]),
                sum(o["files"] for o in a["owns"] if not o["this_run"]),
                "; ".join(a["runs"]),
                jsonio.dumps(a),
            )
            for a in table["accounts"]
        ],
    )
    con.executemany(
        "INSERT INTO case_runs VALUES (?, ?, ?, ?, ?, ?)",
        [
            (
                r["run_id"],
                int(r["this_run"]),
                int(r["used"]),
                r["reason"],
                "; ".join(r["evidence_ids"]),
                r["findings_sha256"],
            )
            for r in table["runs"]
        ],
    )
    con.executemany(
        "INSERT INTO case_clues VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                c["run_id"],
                c["evidence_id"] or None,
                c["finding_id"] or None,
                c["clue"],
                c["value"],
                c["count"],
                c["owner_sid"] or None,
                c["path"] or None,
                c["source_record"] or None,
            )
            for c in table["clues"]
        ],
    )
    con.executemany(
        "INSERT INTO case_devices VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                d["run_id"],
                d["evidence_id"] or None,
                d["finding_id"] or None,
                _join(d["computer_names"]),
                d["serial"],
                d["device"] or None,
                d["times"].get("first_install"),
                d["times"].get("last_arrival"),
                d["times"].get("last_removal"),
                _join(
                    [f"{a['name']} ({a['sid']})" if a["name"] else a["sid"] for a in d["accounts"]]
                ),
                _join(d["same_serial_runs"]),
                jsonio.dumps(d),
            )
            for d in table["devices"]
        ],
    )
    con.executemany(
        "INSERT INTO case_volume_links VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            (
                v["volume_serial"],
                v["run_id"],
                v["evidence_id"] or None,
                v["volume"] or None,
                v["finding_id"] or None,
                v["shortcut_run_id"],
                v["shortcuts"],
                _join(v["computer_names"]),
            )
            for v in table["volume_links"]
        ],
    )
    # This run's own account records first; a name from another run only where this run has
    # none and the case gives exactly one.
    con.execute("CREATE TEMP TABLE account_names (owner_sid TEXT PRIMARY KEY, name, run_id)")
    con.execute(
        "INSERT INTO account_names SELECT owner_sid, MIN(label), ? FROM findings "
        "WHERE artifact_type = 'account' AND owner_sid IS NOT NULL AND label IS NOT NULL "
        "GROUP BY owner_sid",
        (table["run_id"],),
    )
    con.executemany(
        "INSERT OR IGNORE INTO account_names VALUES (?, ?, ?)",
        sorted((sid, n, r) for sid, (n, r) in case_accounts.names_for_this_run(table).items()),
    )
    return {
        f"case_run.{r['run_id']}": r["findings_sha256"]
        for r in table["runs"]
        if r["used"] and not r["this_run"]
    }


_MATCH_TABLE = """CREATE TABLE recycle_carved_matches (
  recycle_finding_id TEXT NOT NULL,
  original_path TEXT,
  deleted TEXT,
  owner_sid TEXT,
  size_bytes INTEGER NOT NULL,
  kind TEXT NOT NULL,
  carved_finding_id TEXT NOT NULL,
  carved_artifact TEXT NOT NULL,
  carved_name TEXT,
  carved_sha256 TEXT,
  carved_record TEXT,
  match TEXT NOT NULL,
  candidates INTEGER NOT NULL
)"""
_MATCH_COLS = (
    "recycle_finding_id",
    "original_path",
    "deleted",
    "owner_sid",
    "size_bytes",
    "kind",
    "carved_finding_id",
    "carved_artifact",
    "carved_name",
    "carved_sha256",
    "carved_record",
    "match",
    "candidates",
)


def _recycle_matches(con: sqlite3.Connection) -> None:
    """Task 4I.29: carved finds that may be Recycle Bin files whose content is gone."""
    con.execute(_MATCH_TABLE)
    cols = ("finding_id", "artifact_type", "parser", "message", "path", "filename",
            "size_bytes", "datetime", "owner_sid", "inode_ref", "sha256",
            "source_record")  # fmt: skip
    # Fixed text from this file only; the artifact types are bound parameters.
    sel = f"SELECT {', '.join(cols)} FROM findings WHERE artifact_type IN (?, ?) ORDER BY rowid"  # noqa: S608 - fixed column names

    def rows(*types: str) -> list[dict[str, Any]]:
        args = (*types, *types)[:2]
        return [dict(zip(cols, r, strict=True)) for r in con.execute(sel, args)]

    found = recycle_match.matches(
        rows("recycle_bin_entry"), rows("carved_file", "carved_index_entry")
    )
    marks = ", ".join("?" for _ in _MATCH_COLS)
    con.executemany(
        f"INSERT INTO recycle_carved_matches VALUES ({marks})",  # noqa: S608 - fixed text
        [tuple(m[c] for c in _MATCH_COLS) for m in found],
    )


def _build_files(con: sqlite3.Connection) -> None:
    con.create_function("airlock_entry", 1, _entry, deterministic=True)
    con.create_function("airlock_extension", 2, _extension, deterministic=True)
    con.create_aggregate("airlock_uniq", 1, _Uniq)  # type: ignore[arg-type]
    con.create_aggregate("airlock_ids", 1, _Ids)  # type: ignore[arg-type]
    for stmt in _FILES_SQL:
        con.execute(stmt)


_SQL_TYPES = {"string": "TEXT", "integer": "INTEGER", "number": "REAL", "boolean": "INTEGER"}


def columns() -> list[tuple[str, str, str]]:
    """``(name, sql_type, json_type)`` for every schema field, in ``findings.FIELDS`` order."""
    props = findings.load_schema()["properties"]
    out = []
    for name in findings.FIELDS:
        json_type = props[name]["type"]
        out.append((name, _SQL_TYPES[json_type], json_type))
    return out


def _create_sql() -> list[str]:
    required = set(findings.REQUIRED_FIELDS)
    cols = []
    for name, sql_type, json_type in columns():
        parts = [f'"{name}"', sql_type]
        if name in required:
            parts.append("NOT NULL")
        if name == "finding_id":
            parts.append("UNIQUE")
        if json_type == "boolean":
            parts.append(f'CHECK ("{name}" IN (0, 1))')
        cols.append(" ".join(parts))
    stmts = [
        "CREATE TABLE findings (\n  " + ",\n  ".join(cols) + "\n)",
        "CREATE INDEX idx_findings_datetime ON findings (datetime)",
        "CREATE INDEX idx_findings_category ON findings (category)",
        "CREATE TABLE export_info (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
        _FILES_TABLE,
    ]
    stmts += [f"CREATE VIEW {name} AS {sql}" for name, sql in VIEWS.items()]
    return stmts


def _value(value: Any, json_type: str) -> Any:
    if value is None:
        return None
    if json_type == "boolean":
        return 1 if value else 0
    if json_type == "number":
        return float(value)
    return value


def build(run_dir: str | os.PathLike[str]) -> Path:
    """Write ``<run>/case.sqlite`` from ``<run>/findings.jsonl`` and return its path."""
    run = Path(run_dir)
    source = run / findings.FINDINGS_NAME
    target = run / SQLITE_NAME
    cols = columns()
    names = [c[0] for c in cols]
    # Column names come from schema.json, never from row data; values are bound parameters.
    quoted = ", ".join(f'"{n}"' for n in names)
    marks = ", ".join("?" for _ in names)
    insert = f"INSERT INTO findings ({quoted}) VALUES ({marks})"  # noqa: S608
    fd, tmp = tempfile.mkstemp(prefix=f".{SQLITE_NAME}.", dir=run)
    os.close(fd)
    Path(tmp).unlink()
    try:
        con = sqlite3.connect(tmp, isolation_level=None)
        try:
            con.execute("PRAGMA page_size = 4096")
            con.execute("PRAGMA encoding = 'UTF-8'")
            con.execute("PRAGMA journal_mode = OFF")
            con.execute("PRAGMA synchronous = OFF")
            con.execute(f"PRAGMA application_id = {APPLICATION_ID}")
            con.execute(f"PRAGMA user_version = {findings.SCHEMA_VERSION}")
            con.execute("BEGIN")
            for stmt in _create_sql():
                con.execute(stmt)
            count = 0
            batch: list[tuple[Any, ...]] = []
            for row in findings.iter_findings(source):
                errors = findings.validate_row(row)
                if errors:
                    raise findings.SchemaError(errors, where=f"{source} row {count + 1}")
                batch.append(tuple(_value(row.get(n), t) for n, _, t in cols))
                count += 1
                if len(batch) >= 5000:
                    con.executemany(insert, batch)
                    batch.clear()
            if batch:
                con.executemany(insert, batch)
            _recycle_matches(con)
            texts_info = textindex.write_sql(con, findings.iter_findings(source), lambda _f: run)
            case_info = _case_tables(con, case_accounts.build(run))
            _build_files(con)
            info = {
                **case_info,
                **texts_info,
                "schema_version": str(findings.SCHEMA_VERSION),
                "findings_sha256": findings.file_sha256(source),
                "row_count": str(count),
                "source": findings.FINDINGS_NAME,
            }
            con.executemany(
                "INSERT INTO export_info (key, value) VALUES (?, ?)", sorted(info.items())
            )
            con.execute("COMMIT")
            con.execute("VACUUM")
        finally:
            con.close()
        Path(tmp).replace(target)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return target


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: python3 -m forensic_analyze.export_sqlite RUN_DIR", file=sys.stderr)
        return 2
    try:
        print(build(args[0]))
    except (OSError, sqlite3.Error, findings.SchemaError) as exc:
        print(
            f"export_sqlite: could not build {SQLITE_NAME}: {exc}. "
            "Check findings.jsonl and free space.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
