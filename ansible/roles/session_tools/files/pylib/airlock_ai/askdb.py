"""Ask the database (task 4H.13): a question in plain words, one read-only query, the rows.

The core of the review window (``airlock_ai.askdb_window``), with no toolkit in it:

1. The local model gets the examiner's question (inside a data block) and the run's
   ``case.sqlite`` tables and views with their columns, never a row, and writes one SQLite
   SELECT statement (``askdb_sql`` prompt).
2. The statement runs on a connection opened read-only (``mode=ro``, ``query_only``), as one
   statement, under an authorizer that allows only reading (no ATTACH, PRAGMA, writes or
   schema changes), with a time limit (``MAX_SECONDS``) and a row limit (``MAX_ROWS``).
3. The examiner sees the statement, the row count and the rows.
4. On request, the model summarises the rows (``askdb_summary`` prompt). Rows reach it only
   inside a data block, cut to ``SUMMARY_CHARS`` characters; the summary says how many rows it
   saw of how many, which finding IDs it cites, and any cited ID that was not among the rows.
   It is labelled as AI output and not a finding, with the model and prompt SHA-256.

A conversation (task 4I.19): questions in one window are turns of one ``Conversation``. Each new
question is sent with the earlier questions and the queries written for them (a second data
block), so a follow-up such as "only the deleted ones" can be understood; each answer is written
with the earlier questions and answers (a data block, context only, never evidence) and from the
rows of its own question only, and every finding ID it cites is checked against those rows. The
model sees no earlier rows. At most ``HISTORY_TURNS`` earlier turns, cut to ``HISTORY_CHARS``.

Every question is recorded in ``<OUTPUT>/review/<case>/<run>/askdb.jsonl`` (outside the
signed run folder), with its conversation ID and turn number, and as event ``askdb`` in the
session log.
Test: tests/unit/test_askdb.py
"""

from __future__ import annotations

import re
import sqlite3
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from airlock_ai import config as cfgmod
from airlock_ai import datablock, llm
from airlock_common import jsonio, paths, sessionlog, timeutil

TOOL = "askdb"
MAX_ROWS = 500
MAX_SECONDS = 20.0
CELL_CHARS = 400
SUMMARY_CHARS = 10000
SQL_TOKENS = 512
SUMMARY_TOKENS = 512
AI_LABEL = "AI-generated summary of query rows; not a finding and not evidence"
HISTORY_TURNS = 6
HISTORY_CHARS = 4000
_FINDING_ID = re.compile(r"\bF-[0-9]{6,}\b")
_ID_COLUMNS = ("finding_id", "finding_ids", "ai_finding_id")
_START = re.compile(r"^\s*(?:--[^\n]*\n\s*|/\*.*?\*/\s*)*(SELECT|WITH)\b", re.I | re.S)
_FENCE = re.compile(r"```(?:sql|sqlite)?\s*(.*?)```", re.I | re.S)
_ALLOWED = {
    sqlite3.SQLITE_SELECT,
    sqlite3.SQLITE_READ,
    sqlite3.SQLITE_FUNCTION,
    sqlite3.SQLITE_RECURSIVE,
}
# Functions a query may call: plain SQLite scalar and aggregate functions only.
_FUNCTIONS = frozenset(
    [
        "abs",
        "avg",
        "coalesce",
        "count",
        "date",
        "datetime",
        "group_concat",
        "hex",
        "ifnull",
        "iif",
        "instr",
        "julianday",
        "length",
        "like",
        "lower",
        "ltrim",
        "max",
        "min",
        "nullif",
        "printf",
        "quote",
        "replace",
        "round",
        "rtrim",
        "strftime",
        "substr",
        "substring",
        "sum",
        "time",
        "total",
        "trim",
        "typeof",
        "unicode",
        "upper",
        "glob",
        "unixepoch",
        "format",
        "concat",
        "concat_ws",
    ]
)


class AskError(RuntimeError):
    """The question could not be answered; the text says why, for the examiner."""


@dataclass
class Schema:
    text: str
    names: list[str]


@dataclass
class Rows:
    columns: list[str]
    rows: list[list[Any]]
    total: int  # rows the statement gave, up to MAX_ROWS + 1
    truncated: bool  # more than MAX_ROWS rows
    seconds: float


@dataclass
class Summary:
    text: str
    declined: bool
    rows_given: int
    rows_total: int
    rows_left_out: bool
    cited: list[str]
    unknown_cited: list[str]
    model_id: str
    model_sha256: str
    prompt_sha256: str
    label: str = AI_LABEL


@dataclass
class Asked:
    question: str
    sql: str = ""
    sql_model_sha256: str = ""
    sql_prompt_sha256: str = ""
    error: str = ""
    result: Rows | None = None
    summary: Summary | None = None
    utc: str = field(default_factory=lambda: timeutil.iso(micro=False))
    conversation: str = ""
    turn: int = 0


@dataclass
class Conversation:
    """The turns of one window session (task 4I.19), oldest first."""

    id: str = field(default_factory=lambda: "C-" + timeutil.iso(micro=True).replace(":", ""))
    turns: list[Asked] = field(default_factory=list)

    def _recent(self, before: Asked | None) -> list[Asked]:
        done = [t for t in self.turns if t is not before]
        if before is not None and before in self.turns:
            done = self.turns[: self.turns.index(before)]
        return done[-HISTORY_TURNS:]

    def sql_history(self, before: Asked | None = None) -> str:
        """Earlier questions and their queries, for the query writer ("" when none)."""
        parts = [
            f"Question {t.turn}: {t.question}\nQuery {t.turn}: {t.sql or '(none written)'}"
            for t in self._recent(before)
        ]
        return "\n\n".join(parts)[-HISTORY_CHARS:]

    def answer_history(self, before: Asked | None = None) -> str:
        """Earlier questions and AI answers, for the answer writer ("" when none)."""
        parts = []
        for t in self._recent(before):
            answer = t.summary.text if t.summary is not None and t.summary.text else "(no answer)"
            parts.append(f"Question {t.turn}: {t.question}\nAnswer {t.turn}: {answer}")
        return "\n\n".join(parts)[-HISTORY_CHARS:]

    def add(self, asked: Asked) -> Asked:
        asked.conversation = self.id
        asked.turn = len(self.turns) + 1
        self.turns.append(asked)
        return asked


# ---------------------------------------------------------------------------------------------
# the database
# ---------------------------------------------------------------------------------------------


def _authorize(action: int, arg1: str | None, arg2: str | None, *_rest: object) -> int:
    if action not in _ALLOWED:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_FUNCTION and (arg2 or "").lower() not in _FUNCTIONS:
        return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK


def connect(path: Path) -> sqlite3.Connection:
    """``case.sqlite`` read-only and locked to reading. A connection is used only in the thread
    that opened it (task 4J.7: the ask window's worker once used the window's and hung)."""
    if not path.is_file():
        raise AskError(f"{path} is not a case database")
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
    conn.execute("PRAGMA query_only = ON")
    conn.set_authorizer(_authorize)
    return conn


def in_own_connection[T](path: Path, work: Callable[[sqlite3.Connection], T]) -> T:
    """Run ``work`` with a connection of its own, opened and closed in the calling thread."""
    conn = connect(path)
    try:
        return work(conn)
    finally:
        conn.close()


def open_db(path: Path) -> tuple[sqlite3.Connection, Schema]:
    """Open ``case.sqlite`` read-only, read its tables and views, then lock it to reading."""
    if not path.is_file():
        raise AskError(f"{path} is not a case database")
    conn = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True, timeout=5)
    conn.execute("PRAGMA query_only = ON")
    names = [
        r[0]
        for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') "
            "AND name NOT LIKE 'sqlite_%' ORDER BY type DESC, name"
        )
    ]
    lines = []
    for name in names:
        cols = [r[1] for r in conn.execute("SELECT * FROM pragma_table_info(?)", (name,))]
        lines.append(f"{name}({', '.join(cols)})")
    conn.set_authorizer(_authorize)
    return conn, Schema("\n".join(lines), names)


def extract_sql(reply: str) -> str:
    """The statement in a model reply: inside a code fence if there is one; trailing ``;`` off."""
    m = _FENCE.search(reply)
    sql = (m.group(1) if m else reply).strip()
    return sql[:-1].rstrip() if sql.endswith(";") else sql


def check_sql(sql: str) -> str:
    if not sql or sql.strip().upper() == "DECLINED":
        raise AskError("the model did not write a query for this question")
    if not _START.match(sql):
        raise AskError("the model's reply is not a SELECT statement, so it was not run")
    return sql


def run_sql(
    conn: sqlite3.Connection,
    sql: str,
    *,
    max_rows: int = MAX_ROWS,
    max_seconds: float = MAX_SECONDS,
) -> Rows:
    """Run one statement under the authorizer, the time limit and the row limit."""
    check_sql(sql)
    start = time.monotonic()
    deadline = start + max_seconds
    conn.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
    try:
        cur = conn.execute(sql)  # one statement only: sqlite3 refuses a second one
        got = cur.fetchmany(max_rows + 1)
    except sqlite3.DatabaseError as exc:
        msg = str(exc)
        if "interrupted" in msg:
            msg = f"the query took longer than {max_seconds:g} seconds and was stopped"
        elif "not authorized" in msg or "prohibited" in msg:
            msg = "the query asked for something other than reading, so it was refused"
        raise AskError(msg) from exc
    finally:
        conn.set_progress_handler(None, 0)
    columns = [d[0] for d in cur.description or []]
    rows = [[_cell(v) for v in r] for r in got[:max_rows]]
    return Rows(columns, rows, len(got), len(got) > max_rows, round(time.monotonic() - start, 2))


def _cell(value: Any) -> Any:
    if isinstance(value, bytes):
        return f"<{len(value)} bytes>"
    if isinstance(value, str) and len(value) > CELL_CHARS:
        return value[:CELL_CHARS] + "..."
    return value


# ---------------------------------------------------------------------------------------------
# the model
# ---------------------------------------------------------------------------------------------


def write_sql(
    client: llm.LlamaClient, schema: Schema, question: str, seed: int = 42, history: str = ""
) -> tuple[str, dict[str, str]]:
    prompt = cfgmod.load_prompt("askdb_sql")
    info = llm.model_info(client)
    text = datablock.wrap(question, kind="examiner question", max_chars=2000)
    if history:
        text += "\n" + datablock.wrap(
            history, kind="earlier questions and queries", max_chars=HISTORY_CHARS
        )
    reply = client.chat(
        prompt.text + "\n" + schema.text,
        text=text,
        seed=seed,
        max_tokens=SQL_TOKENS,
    )
    prov = {"model_sha256": info.model_sha256, "prompt_sha256": prompt.sha256}
    if reply.garbled:  # task 4I.4: never shown as a query, never run
        raise AskError(f"{llm.GARBLED_DETAIL}. Check the AI with airlock-check")
    if reply.declined:
        raise AskError("the model did not write a query for this question")
    return extract_sql(reply.text), prov


def _row_ids(columns: Sequence[str], rows: Sequence[Sequence[Any]]) -> set[str]:
    idx = [i for i, c in enumerate(columns) if c in _ID_COLUMNS]
    found: set[str] = set()
    for r in rows:
        for i in idx:
            found.update(_FINDING_ID.findall(str(r[i] or "")))
    return found


def rows_text(rows: Rows, budget: int | None = None) -> tuple[str, int]:
    """Rows as ``column=value`` lines, as many whole rows as fit ``budget`` characters."""
    budget = SUMMARY_CHARS if budget is None else budget
    lines: list[str] = []
    used = 0
    for r in rows.rows:
        line = " | ".join(
            f"{c}={'' if v is None else v}" for c, v in zip(rows.columns, r, strict=True)
        )
        if used + len(line) + 1 > budget and lines:
            break
        lines.append(line[:budget])
        used += len(line) + 1
    return "\n".join(lines), len(lines)


def summarise(  # noqa: PLR0917 - the turn, its rows, and the conversation before it
    client: llm.LlamaClient,
    question: str,
    sql: str,
    rows: Rows,
    seed: int = 42,
    history: str = "",
) -> Summary:
    prompt = cfgmod.load_prompt("askdb_summary")
    info = llm.model_info(client)
    body, given = rows_text(rows)
    total_note = f"more than {MAX_ROWS}" if rows.truncated else str(len(rows.rows))
    left_out = rows.truncated or given < len(rows.rows)
    head = (
        f"Question: {datablock.clean(question)[:2000]}\nQuery: {sql}\n"
        f"Rows shown: {given} of {total_note}" + (" (cut to fit)" if left_out else "")
    )
    earlier = (
        datablock.wrap(history, kind="earlier questions and answers", max_chars=HISTORY_CHARS)
        + "\n"
        if history
        else ""
    )
    reply = client.chat(
        prompt.text,
        text=head
        + "\n"
        + earlier
        + datablock.wrap(body, kind="query rows", max_chars=SUMMARY_CHARS + 500),
        seed=seed,
        max_tokens=SUMMARY_TOKENS,
    )
    if reply.garbled:  # task 4I.4: never shown as a summary
        raise AskError(f"{llm.GARBLED_DETAIL}. Check the AI with airlock-check")
    text = "" if reply.declined else reply.text.strip()
    cited = sorted(set(_FINDING_ID.findall(text)))
    present = _row_ids(rows.columns, rows.rows[:given])
    return Summary(
        text=text,
        declined=reply.declined,
        rows_given=given,
        rows_total=len(rows.rows),
        rows_left_out=left_out,
        cited=cited,
        unknown_cited=[c for c in cited if c not in present],
        model_id=info.model_id,
        model_sha256=info.model_sha256,
        prompt_sha256=prompt.sha256,
    )


def ask(
    client: llm.LlamaClient,
    conn: sqlite3.Connection,
    schema: Schema,
    question: str,
    conversation: Conversation | None = None,
) -> Asked:
    """Steps 1 to 3: write the statement and run it. Errors are kept in ``Asked.error``. With a
    ``conversation`` the question is its next turn, written with the earlier ones in view."""
    out = Asked(question=question)
    history = ""
    if conversation is not None:
        history = conversation.sql_history()
        conversation.add(out)
    try:
        out.sql, prov = write_sql(client, schema, question, history=history)
        out.sql_model_sha256, out.sql_prompt_sha256 = prov["model_sha256"], prov["prompt_sha256"]
        out.result = run_sql(conn, out.sql)
    except (AskError, llm.LlmError) as exc:
        out.error = str(exc)
    return out


# ---------------------------------------------------------------------------------------------
# the record
# ---------------------------------------------------------------------------------------------


def answer(
    client: llm.LlamaClient, asked: Asked, conversation: Conversation | None = None
) -> Summary:
    """Step 4 for one turn: the AI answer from its rows, with the earlier turns as context."""
    if asked.result is None:
        raise AskError("this question has no rows to answer from")
    history = conversation.answer_history(before=asked) if conversation is not None else ""
    asked.summary = summarise(client, asked.question, asked.sql, asked.result, history=history)
    return asked.summary


def record_path(run_dir: Path) -> Path:
    """``<OUTPUT>/review/<case>/<run>/askdb.jsonl``: beside the run, never inside it."""
    rel = run_dir.resolve().relative_to((paths.output_dir() / "cases").resolve())
    return paths.output_dir() / "review" / rel / "askdb.jsonl"


def record(run_dir: Path, asked: Asked) -> None:
    doc: dict[str, Any] = {
        "utc": asked.utc,
        "question": asked.question,
        "sql": asked.sql,
        "sql_model_sha256": asked.sql_model_sha256,
        "sql_prompt_sha256": asked.sql_prompt_sha256,
        "error": asked.error,
    }
    if asked.conversation:
        doc["conversation"] = asked.conversation
        doc["turn"] = asked.turn
    if asked.result is not None:
        doc["row_count"] = len(asked.result.rows)
        doc["rows_truncated"] = asked.result.truncated
        doc["columns"] = asked.result.columns
    if asked.summary is not None:
        doc["summary"] = asdict(asked.summary)
    path = record_path(run_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(jsonio.dumps(doc).replace("\n", " ") + "\n")
    sessionlog.log_event(
        TOOL, "askdb", run=str(run_dir), sql=asked.sql, error=asked.error,
        rows=doc.get("row_count"), summary=asked.summary is not None,
    )  # fmt: skip
