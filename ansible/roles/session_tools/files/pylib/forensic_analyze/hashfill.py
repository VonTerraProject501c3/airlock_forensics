"""Fill the drive's hash into results written before it was taken (task 4J.9).

A drive read directly is hashed once, after the steps, and its results are written first with
``EVIDENCE_HASH_PENDING`` (64 zeros) as every row's ``evidence_sha256``. On the 2026-12-01 run
(several million rows) writing the results again only to put the hash in took 19.5 minutes. The
hash has the same length as the placeholder, so it is written into the files in place:

* ``findings.jsonl``: each ``"evidence_sha256":"000...0"`` (the writer's compact form; a value
  inside another field would have its quotes escaped) is overwritten where it stands;
* ``case.sqlite``: one ``UPDATE`` of the findings table, in a transaction;
* ``findings.csv``: read and written again row by row with the export's own CSV settings (no
  JSON parsing), the ``evidence_sha256`` column replaced;
* ``findings.bodyfile`` holds no evidence hash and is left as it is.

Measured on 500,000 generated rows (decision log 2026-12-02): writing everything again took
135 s, filling in 8 s, and every file came out byte-identical to writing it again. Anything
unexpected (a count that does not match) raises ``FillError``, and the caller writes the
results again in full.
"""

from __future__ import annotations

import csv
import mmap
import os
import sqlite3
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from forensic_analyze import findings
from forensic_analyze.api import EVIDENCE_HASH_PENDING
from forensic_analyze.export_csv import CSV_NAME
from forensic_analyze.export_sqlite import SQLITE_NAME

_KEY = b'"evidence_sha256":"'


class FillError(RuntimeError):
    """The hash could not be filled in place; write the results again in full."""


@dataclass
class Filled:
    rows: int = 0
    seconds: dict[str, float] = field(default_factory=dict)


def _check(sha256: str) -> None:
    if len(sha256) != len(EVIDENCE_HASH_PENDING) or sha256 == EVIDENCE_HASH_PENDING:
        raise FillError(f"not a drive hash: {sha256!r}")
    int(sha256, 16)


def fill_jsonl(path: Path, sha256: str) -> int:
    """Overwrite every pending ``evidence_sha256`` in ``findings.jsonl``; the number written."""
    old = _KEY + EVIDENCE_HASH_PENDING.encode("ascii") + b'"'
    new = _KEY + sha256.encode("ascii") + b'"'
    n = 0
    with open(path, "r+b") as fh:
        if os.fstat(fh.fileno()).st_size == 0:
            return 0
        with mmap.mmap(fh.fileno(), 0) as mm:
            pos = mm.find(old)
            while pos != -1:
                mm[pos : pos + len(new)] = new
                n += 1
                pos = mm.find(old, pos + len(new))
            mm.flush()
        os.fsync(fh.fileno())
    return n


def fill_sqlite(path: Path, sha256: str) -> int:
    con = sqlite3.connect(path)
    try:
        with con:
            cur = con.execute(
                "UPDATE findings SET evidence_sha256 = ? WHERE evidence_sha256 = ?",
                (sha256, EVIDENCE_HASH_PENDING),
            )
            return int(cur.rowcount)
    finally:
        con.close()


def fill_csv(path: Path, sha256: str) -> int:
    """Write ``findings.csv`` again with the hash in its column, as ``export_csv`` writes it."""
    n = 0
    fd, tmp = tempfile.mkstemp(prefix=f".{CSV_NAME}.", dir=path.parent)
    try:
        with (
            open(path, newline="", encoding="utf-8-sig") as src,
            os.fdopen(fd, "w", encoding="utf-8-sig", newline="") as dst,
        ):
            reader = csv.reader(src, dialect="excel")
            writer = csv.writer(
                dst, dialect="excel", quoting=csv.QUOTE_MINIMAL, lineterminator="\r\n"
            )
            head = next(reader)
            col = head.index("evidence_sha256")
            writer.writerow(head)
            for row in reader:
                if row[col] == EVIDENCE_HASH_PENDING:
                    row[col] = sha256
                    n += 1
                writer.writerow(row)
            dst.flush()
            os.fsync(dst.fileno())
        Path(tmp).replace(path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return n


def fill(run_dir: Path, sha256: str, rows: int, *, clock: object = None) -> Filled:
    """Fill ``sha256`` into the run's results, each file checked to hold ``rows`` rows."""
    import time  # noqa: PLC0415

    _check(sha256)
    tick = clock if callable(clock) else time.monotonic
    out = Filled(rows=rows)
    steps = ((findings.FINDINGS_NAME, fill_jsonl), (SQLITE_NAME, fill_sqlite), (CSV_NAME, fill_csv))
    for name, _step in steps:
        if not (run_dir / name).is_file():
            raise FillError(f"{name} is not there")
    for name, step in steps:
        path = run_dir / name
        t0 = tick()
        got = step(path, sha256)
        out.seconds[name] = round(tick() - t0, 1)
        if got != rows:
            raise FillError(f"{name}: {got} rows had the placeholder, {rows} expected")
    return out
