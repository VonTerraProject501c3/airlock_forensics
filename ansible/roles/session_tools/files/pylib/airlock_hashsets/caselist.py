"""Case hash lists (task 4H.1): hash lists an agency or a case brings, kept apart from the
malware sets and from NSRL.

A list is a text file with one MD5, SHA-1 or SHA-256 per line, as hexadecimal, all of one kind.
Blank lines and lines starting with ``#`` are skipped. Anything else is refused, with the name
of the format when it is a known one (JSON exports, NSRL files, CSV, checksum-tool output and so
on): AIRLOCK does not guess which column of another format is the hash.

``import_list`` copies the hashes into a small SQLite file under
``<state>/case-hashsets/<id>/`` (``hashes.sqlite`` and ``set.json``); the list file itself is
hashed with SHA-256 and is not kept. ``load_sets`` lists what is imported and ``CaseDb.lookup``
checks file hashes against one list.

A match says only that the file's hash is on the named list. It is never called malware, and
the list's meaning is whatever the agency that made it says it is.
"""

from __future__ import annotations

import contextlib
import json
import re
import shutil
import sqlite3
import tempfile
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from airlock_common import hashing, jsonio, paths, timeutil

DIR_NAME = "case-hashsets"
DB_NAME = "hashes.sqlite"
META_NAME = "set.json"
ALGORITHMS = {32: "md5", 40: "sha1", 64: "sha256"}
MAX_LINE = 4096
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_BATCH = 50_000


class CaseListError(Exception):
    """The list was refused, or an imported list cannot be used. The text says why."""


@dataclass(frozen=True)
class CaseSet:
    set_id: str  # folder name
    name: str  # as shown in findings and the report
    algorithm: str  # md5 | sha1 | sha256
    count: int  # distinct hashes
    source_name: str
    source_sha256: str
    imported_utc: str
    path: Path  # the SQLite file

    @property
    def version(self) -> str:
        """Short form of the list file's SHA-256, used where other sets show a version."""
        return f"sha256 {self.source_sha256[:16]}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.set_id,
            "name": self.name,
            "algorithm": self.algorithm,
            "count": self.count,
            "source_name": self.source_name,
            "source_sha256": self.source_sha256,
            "imported_utc": self.imported_utc,
        }


def root_dir() -> Path:
    return paths.state_dir() / DIR_NAME


def clean_name(text: str) -> str:
    """A display name with no control or format characters, at most 80 characters."""
    kept = "".join(" " if unicodedata.category(c)[0] in {"C", "Z"} else c for c in text)
    return " ".join(kept.split())[:80]


def set_id_for(name: str) -> str:
    ident = re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")[:64]
    if not _ID.match(ident):
        raise CaseListError(
            f"the name '{clean_name(name)}' has no letters or digits to make a folder name from; "
            "give another with --name"
        )
    return ident


# --------------------------------------------------------------------------- reading a list


def _format_name(head: bytes) -> str | None:  # noqa: PLR0911 - one return per known format
    """The name of a known format that is not a plain hash list, from the file's first bytes."""
    text = head.decode("utf-8", "replace").lstrip("\ufeff").lstrip()
    low = text.lower()
    if head.startswith(b"SQLite format 3"):
        return "an SQLite database (NSRL RDS 3 ships as one)"
    if head.startswith((b"PK\x03\x04", b"\x1f\x8b", b"7z\xbc\xaf", b"Rar!")):
        return "a compressed archive (unpack it first)"
    if b"\x00" in head:
        return "a binary file (an EnCase or X-Ways hash set, for example)"
    if low.startswith(("{", "[")):
        return "JSON (Project VIC and CAID exports are JSON)"
    if low.startswith("<"):
        return "XML or HTML"
    if low.startswith('"sha-1","md5","crc32"'):
        return "an NSRL RDS 2 file (NSRLFile.txt)"
    if low.startswith("%%%% hashdeep"):
        return "hashdeep output"
    first = text.splitlines()[0] if text else ""
    if re.match(r"^[0-9a-fA-F]{32,128} +\*?\S", first):
        return "checksum-tool output (a hash and a file name on each line)"
    if re.match(r"^(MD5|SHA1|SHA256|SHA-1|SHA-256)\s*\(", first, re.I):
        return "BSD-style checksum output"
    if "," in first or "\t" in first or ";" in first:
        return "a table with several columns (CSV or tab-separated)"
    return None


def read_hashes(path: Path) -> tuple[str, Iterator[bytes]]:
    """Check the first line and return ``(algorithm, hashes)``; the iterator checks the rest.

    Raises ``CaseListError`` for a format that is not a plain list, a line that is not a hash,
    or hashes of more than one kind."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError as exc:
        raise CaseListError(f"cannot read {path}: {exc.strerror or exc}") from exc
    known = _format_name(head)
    if known:
        raise CaseListError(
            f"{path.name} is {known}, not a plain hash list. Wanted: one MD5, SHA-1 or SHA-256 "
            "per line and nothing else"
        )
    algorithm = ""
    for _n, value in _lines(path):
        algorithm = ALGORITHMS.get(len(value), "")
        break
    if not algorithm:
        raise CaseListError(f"{path.name} holds no MD5, SHA-1 or SHA-256 values")
    width = next(k for k, v in ALGORITHMS.items() if v == algorithm)

    def values() -> Iterator[bytes]:
        for n, value in _lines(path):
            if len(value) != width:
                other = ALGORITHMS.get(len(value))
                what = f"a {_label(other)}" if other else f"{len(value)} hexadecimal digits"
                raise CaseListError(
                    f"{path.name} line {n} is {what}, but the list started with "
                    f"{_label(algorithm)} values. Put each kind in its own list"
                )
            yield bytes.fromhex(value)

    return algorithm, values()


def _label(algorithm: str) -> str:
    return {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256"}[algorithm]


def _lines(path: Path) -> Iterator[tuple[int, str]]:
    with open(path, "rb") as fh:
        for n, raw in enumerate(fh, start=1):
            if len(raw) > MAX_LINE:
                raise CaseListError(f"{path.name} line {n} is too long to be a hash")
            try:
                line = raw.decode("ascii").strip()
            except UnicodeDecodeError:
                if n == 1 and raw.startswith(b"\xef\xbb\xbf"):
                    line = raw[3:].decode("ascii", "replace").strip()
                else:
                    raise CaseListError(f"{path.name} line {n} is not plain text") from None
            if not line or line.startswith("#"):
                continue
            if not _HEX.match(line):
                raise CaseListError(
                    f"{path.name} line {n} is not a hash (only hexadecimal digits are allowed)"
                )
            yield n, line.lower()


# --------------------------------------------------------------------------- import and remove


def import_list(source: Path, name: str | None = None, *, replace: bool = False) -> CaseSet:
    """Check ``source`` and import it under ``name`` (default: the file name without suffix)."""
    shown = clean_name(name or source.stem)
    set_id = set_id_for(shown)
    dest = root_dir() / set_id
    if dest.exists() and not replace:
        raise CaseListError(
            f"a case hash list named '{set_id}' is already imported; pick another --name, or "
            "use --replace to put this file in its place"
        )
    algorithm, values = read_hashes(source)
    root_dir().mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix=f".{set_id}.", dir=root_dir()))
    try:
        db = sqlite3.connect(tmp / DB_NAME)
        try:
            db.execute("CREATE TABLE hashes (h BLOB PRIMARY KEY) WITHOUT ROWID")
            batch: list[tuple[bytes]] = []
            for value in values:
                batch.append((value,))
                if len(batch) >= _BATCH:
                    db.executemany("INSERT OR IGNORE INTO hashes VALUES (?)", batch)
                    batch.clear()
            db.executemany("INSERT OR IGNORE INTO hashes VALUES (?)", batch)
            db.commit()
            count = int(db.execute("SELECT count(*) FROM hashes").fetchone()[0])
        finally:
            db.close()
        meta = {
            "id": set_id,
            "name": shown,
            "algorithm": algorithm,
            "count": count,
            "source_name": clean_name(source.name),
            "source_sha256": hashing.sha256_file(source),
            "imported_utc": timeutil.iso(),
        }
        jsonio.dump_json(tmp / META_NAME, meta)
        (tmp / DB_NAME).chmod(0o644)
        (tmp / META_NAME).chmod(0o644)
        tmp.chmod(0o755)
        if dest.exists():
            shutil.rmtree(dest)
        tmp.replace(dest)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return _load(dest)


def remove(set_id: str) -> None:
    if not _ID.match(set_id) or not (root_dir() / set_id / META_NAME).is_file():
        raise CaseListError(f"no imported case hash list is named '{clean_name(set_id)}'")
    shutil.rmtree(root_dir() / set_id)


def _load(folder: Path) -> CaseSet:
    try:
        meta = json.loads((folder / META_NAME).read_text(encoding="utf-8"))
        algorithm = str(meta["algorithm"])
        if algorithm not in ALGORITHMS.values() or not (folder / DB_NAME).is_file():
            raise ValueError("incomplete")
        return CaseSet(
            set_id=folder.name,
            name=clean_name(str(meta["name"])) or folder.name,
            algorithm=algorithm,
            count=int(meta["count"]),
            source_name=clean_name(str(meta.get("source_name", ""))),
            source_sha256=str(meta["source_sha256"]),
            imported_utc=str(meta.get("imported_utc", "")),
            path=folder / DB_NAME,
        )
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise CaseListError(f"the case hash list in {folder} is damaged; import it again") from exc


def load_sets() -> tuple[list[CaseSet], list[str]]:
    """Every imported list, by id, and one line for each folder that could not be used."""
    sets: list[CaseSet] = []
    problems: list[str] = []
    try:
        folders = sorted(p for p in root_dir().iterdir() if p.is_dir() and _ID.match(p.name))
    except FileNotFoundError:
        return [], []
    except OSError as exc:
        # Not readable is not the same as none imported: say so, never pass silently.
        return [], [f"case hash lists in {root_dir()} cannot be read: {exc.strerror or exc}"]
    for folder in folders:
        try:
            sets.append(_load(folder))
        except CaseListError as exc:
            problems.append(str(exc))
    return sets, problems


# --------------------------------------------------------------------------- lookup


class CaseDb(contextlib.AbstractContextManager["CaseDb"]):
    """One imported list, opened read-only."""

    def __init__(self, case_set: CaseSet) -> None:
        self.case_set = case_set
        try:
            self._db = sqlite3.connect(f"file:{case_set.path}?mode=ro&immutable=1", uri=True)
            self._db.execute("SELECT 1 FROM hashes LIMIT 1").fetchall()
        except sqlite3.Error as exc:
            raise CaseListError(
                f"case hash list '{case_set.name}' cannot be opened: {exc}"
            ) from exc

    def __exit__(self, *exc: object) -> None:
        self._db.close()

    def lookup(self, files: Mapping[str, Mapping[str, str]]) -> set[str]:
        """Keys of ``files`` (key -> {md5, sha1, sha256}) whose hash is on the list."""
        algorithm = self.case_set.algorithm
        found: set[str] = set()
        try:
            for key, hashes in files.items():
                value = hashes.get(algorithm) or ""
                if not value:
                    continue
                row = self._db.execute(
                    "SELECT 1 FROM hashes WHERE h = ?", (bytes.fromhex(value),)
                ).fetchone()
                if row:
                    found.add(key)
        except (sqlite3.Error, ValueError) as exc:
            raise CaseListError(
                f"case hash list '{self.case_set.name}' could not be read: {exc}"
            ) from exc
        return found
