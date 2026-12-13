"""Accounts across the drives of a case (task 4I.25).

The 2026-11-29 review target was a storage drive: files owned by account SIDs of several computers,
no account records on it. These tests build a case with a storage-drive run and a system-drive
run (synthetic rows, no evidence), sign them as forensic-analyze does, and check that the storage
run's files get the name the system run's SAM records, which run named it, and that an unsigned,
changed or contradicting run never supplies a name. Clues (shortcut computer names, Users
folders, Recycle Bin folders, document author fields) are listed as recorded text only.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from test_findings_support import base_row

from evidence_report import cli, inputs, render
from forensic_analyze import accounts, case_accounts, export_sqlite, findings, signing
from forensic_analyze.modules import documents, users
from forensic_analyze.parsers import lnk

COMPUTER = "S-1-5-21-2272795681-1449670937-3725312494"
SID = f"{COMPUTER}-1001"
OTHER = "S-1-5-21-1111111111-2222222222-3333333333-1001"
STORAGE = "R-20261130T100000Z-aaaaaa"
SYSTEM = "R-20261130T120000Z-bbbbbb"
LATER = "R-20261130T140000Z-cccccc"

needs_openssl = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")


# -- clues on one volume -----------------------------------------------------------------------


def test_shortcut_records_the_computer_name() -> None:
    data = lnk.build("C:\\x.txt", created=1, accessed=1, modified=1, size=1, machine_id="PC-07")
    assert lnk.parse(data).machine_id == "PC-07"
    assert lnk.parse(lnk.build("C:\\x", created=1, accessed=1, modified=1, size=1)).machine_id == ""
    # A tracker block cut short by the end of the file gives no name, and no error.
    assert lnk.parse(data[:-40]).machine_id == ""


def test_document_author_fields_but_not_the_program() -> None:
    meta = {
        "PDF:Author": "Writer A",
        "PDF:Creator": "Some Word Processor",  # the program, not an author
        "XMP:Creator": ["Writer A", "Writer  B"],
        "FlashPix:LastModifiedBy": "  Writer C ",
        "File:FileType": "PDF",
    }
    assert documents.author_fields(meta) == [
        ("FlashPix:LastModifiedBy", "Writer C"),
        ("PDF:Author", "Writer A"),
        ("XMP:Creator", "Writer B"),
    ]


def test_profile_and_recycle_bin_folders_are_clues() -> None:
    def rec(is_dir: bool) -> Any:
        return SimpleNamespace(is_dir=is_dir)

    table = [
        {"entry": 40, "seq": 1, "in_use": True, "path": "/Users/kim", "owner_sid": SID, "line": 1},
        {"entry": 41, "seq": 1, "in_use": True, "path": "/Users/Public", "owner_sid": SID,
         "line": 2},
        {"entry": 42, "seq": 2, "in_use": False, "path": "/Users/old", "owner_sid": OTHER,
         "line": 3},
        {"entry": 43, "seq": 1, "in_use": True, "path": "/Users/desktop.ini", "owner_sid": SID,
         "line": 4},
        {"entry": 44, "seq": 1, "in_use": True, "path": f"/$RECYCLE.BIN/{SID.lower()}",
         "owner_sid": SID, "line": 5},
        {"entry": 45, "seq": 1, "in_use": True, "path": "/Data/Users/kim", "owner_sid": SID,
         "line": 6},
    ]  # fmt: skip
    index = SimpleNamespace(records={t["entry"]: rec(t["entry"] != 43) for t in table})
    counts: Counter[str] = Counter()
    rows = users.folder_clue_rows(
        SimpleNamespace(index=0), table, index, "modules/users/owners-v0.jsonl", counts
    )
    got = [(accounts.clue_of(r)["clue"], accounts.clue_of(r)["value"]) for r in rows]
    assert got == [
        ("profile_folder", "kim"),
        ("profile_folder", "old"),
        ("recycle_bin_folder", SID),
    ]
    assert counts["account_clues"] == 3
    assert "deleted" in rows[1]["message"] and rows[1]["owner_sid"] == OTHER
    for r in rows:
        assert r["artifact_type"] == "account_clue" and "not matched" in r["message"]
        assert r["source_record"].startswith("modules/users/owners-v0.jsonl#L")


def test_computer_part_of_a_sid() -> None:
    assert case_accounts.computer_part(SID) == COMPUTER
    assert case_accounts.computer_part("S-1-5-18") == ""
    assert case_accounts.computer_part("S-1-5-21-1-2-3") == ""


# -- runs of one case ----------------------------------------------------------------------------


def _users_row(**kw: Any) -> dict[str, Any]:
    return base_row(**{"category": "users", "source_tool": "forensic-analyze",
                       "tool_version": "users 3", **kw})  # fmt: skip


def _storage_rows() -> list[dict[str, Any]]:
    return [
        base_row(
            path="/photos/a.jpg",
            filename="a.jpg",
            inode_ref="v0:64-1",
            allocated=True,
            owner_sid=SID,
            message="File, allocated.",
        ),
        _users_row(
            artifact_type="owner_sid_summary",
            parser="airlock.sds",
            owner_sid=SID,
            message=f"Account SID {SID} (a local or domain account) owns 5 files and folders on "
            "volume 0.",
        ),
        _users_row(
            artifact_type="accounts_not_on_volume",
            parser="airlock.roles",
            message="Volume 0 holds no operating system.",
        ),
    ]


def _system_rows(name: str = "kim", computer: str = "PC-07") -> list[dict[str, Any]]:
    return [
        _users_row(
            artifact_type="computer_identity",
            parser="airlock.regf",
            owner_sid=COMPUTER,
            label=computer,
            message=f"Volume 0 is the Windows system of computer {computer}.",
        ),
        _users_row(
            artifact_type="account",
            parser="airlock.regf",
            owner_sid=SID,
            label=name,
            message=f"Account {name!r} (SID {SID}) is a local account of this computer.",
        ),
        _users_row(**accounts.clue_row(
            "lnk_machine_id", "PC-07", "2 shortcut files record it.", source_record="x.lnk#0",
            parser="airlock.lnk", tool_version="lnk 1", count=2,
        )),
    ]  # fmt: skip


def _run(
    case: Path, run_id: str, rows: list[dict[str, Any]], *, sign: bool = True, serial: str = ""
) -> Path:
    run = case / run_id
    run.mkdir(parents=True)
    (run / "run.json").write_text(
        json.dumps({"run_id": run_id, "target": {"serial": serial, "model": "Test disk"}}),
        encoding="utf-8",
    )
    with findings.FindingsWriter(
        findings.part_path(run, "users"),
        run_id=run_id,
        evidence_id=f"EX-{run_id[-1]}",
        evidence_sha256="5" * 64,
        module="users",
    ) as w:
        for r in rows:
            w.emit({k: v for k, v in r.items() if v is not None})
    findings.merge(run, ["users"])
    export_sqlite.build(run)
    if sign:
        signing.hash_and_sign(run, case.parents[1])
    return run


@pytest.fixture
def case(tmp_path: Path, airlock_env: Path) -> Path:
    del airlock_env
    if shutil.which("openssl") is None:
        pytest.skip("needs openssl")
    d = tmp_path / "out" / "cases" / "C-1"
    d.mkdir(parents=True)
    return d


def _files(db: Path) -> list[tuple[Any, ...]]:
    con = sqlite3.connect(db)
    try:
        return con.execute(
            "SELECT path, owner_sid, owner_account, owner_account_run FROM files ORDER BY file_id"
        ).fetchall()
    finally:
        con.close()


def _entry(table: dict[str, Any], sid: str = SID) -> dict[str, Any]:
    return next(a for a in table["accounts"] if a["sid"] == sid)


@needs_openssl
def test_a_system_run_names_the_storage_runs_accounts(case: Path) -> None:
    storage = _run(case, STORAGE, _storage_rows())
    # Alone, the storage drive names nobody: it holds no account records.
    alone = case_accounts.build(storage)
    assert _entry(alone)["status"] == "not_named" and _entry(alone)["computer_names"] == []
    assert _files(storage / "case.sqlite") == [("/photos/a.jpg", SID, None, None)]

    system = _run(case, SYSTEM, _system_rows())
    table = case_accounts.build(storage)
    e = _entry(table)
    assert e["status"] == "named" and e["names"] == ["kim"]
    assert e["computer_sid"] == COMPUTER and e["computer_names"] == ["PC-07"]
    assert e["named_by"][0]["run_id"] == SYSTEM and not e["named_by"][0]["this_run"]
    assert e["owns"] == [{"run_id": STORAGE, "evidence_id": "EX-a", "files": 5, "this_run": True}]
    assert [r["run_id"] for r in table["runs"] if r["used"]] == [STORAGE, SYSTEM]
    assert table["clues"][0]["value"] == "PC-07" and table["clues"][0]["run_id"] == SYSTEM

    # The system run's own view: the name is its own, the files are in the other run.
    mine = _entry(case_accounts.build(system))
    assert mine["named_by"][0]["this_run"] and mine["owns"][0]["run_id"] == STORAGE

    # Rebuilding the storage run's database puts the name on its files, with the run that named it.
    export_sqlite.build(storage)
    assert _files(storage / "case.sqlite") == [("/photos/a.jpg", SID, "kim", SYSTEM)]
    con = sqlite3.connect(storage / "case.sqlite")
    info = dict(con.execute("SELECT key, value FROM export_info").fetchall())
    status = con.execute("SELECT status, files_here FROM case_accounts WHERE sid = ?", (SID,))
    assert status.fetchone() == ("named", 5)
    con.close()
    assert info[f"case_run.{SYSTEM}"] == findings.file_sha256(system / "findings.jsonl")


@needs_openssl
def test_a_changed_or_unsigned_run_names_nobody(case: Path) -> None:
    storage = _run(case, STORAGE, _storage_rows())
    system = _run(case, SYSTEM, _system_rows())
    _run(case, LATER, _system_rows(name="someone-else"), sign=False)
    table = case_accounts.build(storage)
    later = next(r for r in table["runs"] if r["run_id"] == LATER)
    assert not later["used"] and "outputs.sha256 is missing" in later["reason"]
    assert _entry(table)["names"] == ["kim"]

    data = (system / "findings.jsonl").read_bytes()
    (system / "findings.jsonl").write_bytes(data.replace(b'"kim"', b'"pat"'))
    table = case_accounts.build(storage)
    sysrun = next(r for r in table["runs"] if r["run_id"] == SYSTEM)
    assert not sysrun["used"] and "changed: findings.jsonl" in sysrun["reason"]
    assert _entry(table)["status"] == "not_named"
    export_sqlite.build(storage)
    assert _files(storage / "case.sqlite")[0][2] is None


@needs_openssl
def test_runs_that_disagree_give_no_name(case: Path) -> None:
    storage = _run(case, STORAGE, _storage_rows())
    _run(case, SYSTEM, _system_rows(name="kim"))
    _run(case, LATER, _system_rows(name="kim2"))
    e = _entry(case_accounts.build(storage))
    assert e["status"] == "names_differ" and e["names"] == ["kim", "kim2"]
    export_sqlite.build(storage)
    assert _files(storage / "case.sqlite")[0][2] is None  # neither name is chosen


@needs_openssl
def test_this_runs_own_record_comes_first(case: Path) -> None:
    _run(case, SYSTEM, _system_rows(name="kim"))
    both = _run(case, LATER, _storage_rows() + _system_rows(name="kim2"))
    export_sqlite.build(both)
    assert _files(both / "case.sqlite")[0][2:] == ("kim2", LATER)


@needs_openssl
def test_the_report_lists_accounts_across_the_case(case: Path) -> None:
    storage = _run(case, STORAGE, _storage_rows())
    _run(case, SYSTEM, _system_rows())
    export_sqlite.build(storage)
    with inputs.CaseDB(storage / "case.sqlite") as db:
        blocks = render._case_account_blocks(db)
    text = "\n".join(b.md() for b in blocks)
    assert "Accounts across this case" in text
    row = next(line for line in text.splitlines() if SID in line)
    assert "| PC-07 | kim |" in row and SYSTEM in row and "| 5 | 0 |" in row
    assert "not who used it" in text and "not matched to account names" in text


@needs_openssl
def test_report_rerun_takes_in_a_later_run_and_resigns(case: Path) -> None:
    from test_report_render import make_run  # noqa: PLC0415

    run = make_run(case.parents[2])
    signing.hash_and_sign(run, case.parents[1])
    _run(run.parent, SYSTEM, _system_rows())
    # findings.jsonl is not rebuilt (it is the signed system of record); case.sqlite is.
    before = (run / "case.sqlite").read_bytes()
    assert cli.main([str(run), "--no-model"]) == 0
    assert (run / "case.sqlite").read_bytes() == before
    assert cli.main([str(run), "--no-model", "--case-accounts"]) == 0
    assert signing.verify(run) == []
    con = sqlite3.connect(run / "case.sqlite")
    assert con.execute("SELECT count(*) FROM case_runs WHERE used = 1").fetchone() == (2,)
    con.close()
    assert "Accounts across this case" in (run / "report.md").read_text(encoding="utf-8")


# -- drives seen by computers in the case (task 4I.26) -------------------------------------------

USB_SERIAL = "575836314135333932353036"


def _device_rows() -> list[dict[str, Any]]:
    times = {
        "first_install": "2023-09-24T03:33:20.000000Z",
        "last_arrival": "2024-01-17T21:20:00Z",
    }
    return [
        base_row(**{"category": "system", "artifact_type": "usb_device", "parser": "airlock.regf",
                    "source_tool": "forensic-analyze", "tool_version": "users 4",
                    "label": USB_SERIAL, "message": "USB storage device.",
                    "text": json.dumps({"friendly_name": "TestCo Portable Disk", "times": times,
                                        "serial": USB_SERIAL})}),
        _users_row(artifact_type="account_mountpoint", parser="airlock.regf", owner_sid=SID,
                   label="kim", message="Recorded under account 'kim'.",
                   text=json.dumps({"value": "{4b1d}", "usb_serial": USB_SERIAL})),
        _users_row(artifact_type="lnk_file", parser="airlock.lnk", path="/Users/kim/a.lnk",
                   message="Shortcut.", text="target: E:\\photos\\a.jpg; volume serial: 5E6F7081"),
        _users_row(artifact_type="lnk_file", parser="airlock.lnk", path="/Users/kim/b.lnk",
                   message="Shortcut.", text="target: E:\\b.jpg; volume serial: 5E6F7081"),
    ]  # fmt: skip


def _volume_row() -> dict[str, Any]:
    return base_row(
        category="system",
        artifact_type="volume_identity",
        parser="fsstat",
        label="5E6F7081",
        inode_ref="v0:volume",
        message="Volume 0 has volume serial number 1A2B3C4D5E6F7081.",
    )


@needs_openssl
def test_a_storage_drive_is_tied_to_the_computer_it_was_connected_to(case: Path) -> None:
    storage = _run(case, STORAGE, [*_storage_rows(), _volume_row()], serial=USB_SERIAL.lower())
    _run(case, SYSTEM, [*_system_rows(), *_device_rows()], serial="SYSDISK-1")
    table = case_accounts.build(storage)
    (dev,) = table["devices"]
    assert dev["run_id"] == SYSTEM and dev["computer_names"] == ["PC-07"]
    assert dev["same_serial_runs"] == [STORAGE]  # serials compare without case
    assert dev["accounts"] == [{"sid": SID, "name": "kim"}]
    (link,) = table["volume_links"]
    assert (link["run_id"], link["shortcut_run_id"], link["shortcuts"]) == (STORAGE, SYSTEM, 2)
    assert link["computer_names"] == ["PC-07"]
    export_sqlite.build(storage)
    con = sqlite3.connect(storage / "case.sqlite")
    row = con.execute(
        "SELECT computer_names, accounts, same_serial_runs, first_install FROM case_devices"
    ).fetchone()
    con.close()
    assert row == ("PC-07", f"kim ({SID})", STORAGE, "2023-09-24T03:33:20.000000Z")
    with inputs.CaseDB(storage / "case.sqlite") as db:
        text = "\n".join(b.md() for b in render._case_account_blocks(db))
    assert "| this run |" in text and "not unique" in text and "| 2 |" in text


@needs_openssl
def test_a_different_serial_is_not_a_match(case: Path) -> None:
    storage = _run(case, STORAGE, _storage_rows(), serial="OTHER-SERIAL")
    _run(case, SYSTEM, [*_system_rows(), *_device_rows()])
    (dev,) = case_accounts.build(storage)["devices"]
    assert dev["same_serial_runs"] == []
    assert case_accounts.build(storage)["volume_links"] == []  # the storage run has no serial row


@needs_openssl
def test_a_run_whose_run_json_changed_is_not_used(case: Path) -> None:
    storage = _run(case, STORAGE, _storage_rows(), serial=USB_SERIAL)
    system = _run(case, SYSTEM, [*_system_rows(), *_device_rows()])
    doc = json.loads((system / "run.json").read_text(encoding="utf-8"))
    doc["target"]["serial"] = "EDITED"
    (system / "run.json").write_text(json.dumps(doc), encoding="utf-8")
    table = case_accounts.build(storage)
    sysrun = next(r for r in table["runs"] if r["run_id"] == SYSTEM)
    assert not sysrun["used"] and "changed: run.json" in sysrun["reason"]
    assert table["devices"] == []
