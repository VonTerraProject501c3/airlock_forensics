"""The ask window answers or says why (task 4J.7).

On a test laptop on 2026-12-02 the model wrote the query in 4 seconds, then running it
failed: the database connection the window opened was used in its worker thread
(``sqlite3.ProgrammingError``), an error the worker did not catch, so the thread ended without a
word and the window waited for ever. Questions now run through the real worker helper, each
with a connection of its own opened in that thread, and any failure reaches the window.
"""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path
from typing import Any

import pytest
from test_askdb import FakeClient, case_db

from airlock_ai import askdb, askdb_window

__all__ = ["case_db"]


def _through_the_worker(work: Any) -> Any:
    """What the window does: work in a thread, the result posted back, waited for here."""
    got: list[Any] = []
    ready = threading.Event()

    def post(fn: Any) -> None:
        fn()
        ready.set()

    thread = askdb_window.in_worker(work, got.append, post)
    assert ready.wait(10), "the window would still be waiting"
    thread.join(5)
    return got[0]


def test_the_laptop_failure_a_connection_from_another_thread(case_db: Any) -> None:
    _run, db = case_db
    conn, _schema = askdb.open_db(db)
    out = _through_the_worker(lambda: askdb.run_sql(conn, "SELECT count(*) FROM findings"))
    conn.close()
    # Shown as an error with its reason, never a silent end of the thread.
    assert isinstance(out, askdb_window.WindowError)
    assert str(out).startswith("ProgrammingError: SQLite objects created in a thread")


def test_a_question_through_the_real_worker_gets_its_rows(case_db: Any) -> None:
    _run, db = case_db
    conn, schema = askdb.open_db(db)
    conn.close()
    client = FakeClient(sql="```sql\nSELECT finding_id, path FROM v_deleted;\n```")
    conv = askdb.Conversation()
    out = _through_the_worker(
        lambda: askdb.in_own_connection(
            db, lambda c: askdb.ask(client, c, schema, "Which files were deleted?", conv)
        )
    )
    assert isinstance(out, askdb.Asked), out
    assert out.error == "" and out.result is not None and out.result.rows
    assert out.result.columns == ["finding_id", "path"]


def test_known_errors_keep_their_text() -> None:
    def boom() -> None:
        raise askdb.AskError("the model did not write a query for this question")

    out = _through_the_worker(boom)
    assert isinstance(out, askdb.AskError) and "did not write a query" in str(out)


def test_an_own_connection_is_read_only_and_closed(case_db: Any) -> None:
    _run, db = case_db
    kept: list[sqlite3.Connection] = []

    def work(c: sqlite3.Connection) -> int:
        kept.append(c)
        with pytest.raises(sqlite3.DatabaseError):
            c.execute("CREATE TABLE x (a)")
        return int(c.execute("SELECT count(*) FROM findings").fetchone()[0])

    assert askdb.in_own_connection(db, work) > 0
    with pytest.raises(sqlite3.ProgrammingError):
        kept[0].execute("SELECT 1")  # closed


def test_the_window_has_no_connection_shared_with_its_worker() -> None:
    src = Path(askdb_window.__file__).read_text(encoding="utf-8")
    assert "askdb.ask(client, conn," not in src and "askdb.run_sql(conn," not in src
    assert src.count("askdb.in_own_connection(") == 2
