"""Account names from the evidence's own records (task 4I.24).

Every hive here is synthetic (``regf_writer``), with made-up accounts. On the 2026-11-29 review
the analyst saw a Recycle Bin account only as ``S-1-5-21-...-1001``: no step read the SAM.
"""

from __future__ import annotations

import json
import struct
from collections import Counter
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import regf_writer as w
from account_hives import (
    CREATED,
    MACHINE,
    _user_v,
    sam_hive,
    software_hive,
    system_hive,
)

from forensic_analyze import accounts, export_sqlite
from forensic_analyze.api import Volume
from forensic_analyze.modules import users
from forensic_analyze.parsers import regf

# -- the hive reader -------------------------------------------------------------------------


def test_reader_walks_keys_values_and_times() -> None:
    h = regf.Hive(sam_hive())
    k = h.open(r"sam\DOMAINS\account\Users\Names\tester")  # case-blind, like Windows
    assert k is not None and k.last_write == CREATED
    assert k.values()[0].type == 0x3E9  # Names\<name>: the default value's type is the RID
    assert h.open(r"SAM\Domains\Nope") is None


@pytest.mark.parametrize(
    ("mutate", "why"),
    [
        (lambda b: b"xxxx" + b[4:], "regf"),
        (lambda b: b[:0x24] + struct.pack("<I", 10**9) + b[0x28:], "outside the hive"),
        (lambda b: b[:5000], "outside the hive|bad size"),
    ],
    ids=["signature", "root-offset", "truncated"],
)
def test_reader_refuses_damaged_hives(mutate: Any, why: str) -> None:
    with pytest.raises(regf.RegfError, match=why):
        h = regf.Hive(mutate(sam_hive()))
        h.open(r"SAM\Domains\Account\Users")


def test_reader_stops_on_a_subkey_list_that_loops() -> None:
    data = bytearray(w.hive(w.key("ROOT", subkeys=[w.key("A"), w.key("B")])))
    h = regf.Hive(bytes(data))
    root = h.root()
    # Make an "ri" list that points to itself, in place of the root's "lf" list.
    pos = regf.BASE_BLOCK + root._subkey_list
    data[pos + 4 : pos + 12] = b"ri" + struct.pack("<HI", 1, root._subkey_list)
    with pytest.raises(regf.RegfError, match="loop"):
        regf.Hive(bytes(data)).root().subkeys()


def test_reader_reads_big_data() -> None:
    big = bytes(range(256)) * 80  # 20,480 bytes: stored as "db" segments by Windows
    h = regf.Hive(w.hive(w.key("ROOT", [("Small", w.REG_BINARY, b"abcdefgh")])))
    assert h.root().value("small").data == b"abcdefgh"
    raw = w.hive(w.key("ROOT", [("Big", w.REG_BINARY, big)]))
    assert b"db\x02\x00" in raw  # stored in two "db" segments, as Windows does
    assert regf.Hive(raw).root().value("Big").data == big


# -- accounts ----------------------------------------------------------------------------------


def test_sam_names_every_local_account() -> None:
    sam = regf.Hive(sam_hive())
    assert accounts.machine_sid(sam) == MACHINE
    admin, tester = accounts.sam_accounts(sam)
    assert (admin.name, admin.rid, admin.disabled, admin.login_count) == (
        "Administrator",
        500,
        True,
        0,
    )
    assert tester.sid == f"{MACHINE}-1001" and tester.name == "tester"
    assert tester.full_name_field == "Test Account"
    assert tester.linked_online_account == "tester@example.invalid"
    assert tester.created == CREATED
    assert tester.last_login.startswith("2023-09-")
    assert tester.login_count == 17 and tester.failed_logins == 2 and tester.disabled is False
    assert tester.source == r"SAM#SAM\Domains\Account\Users\000003E9"


def test_profile_list_adds_folders_and_accounts_from_elsewhere() -> None:
    found, msid = accounts.windows_accounts(regf.Hive(sam_hive()), regf.Hive(software_hive()))
    assert msid == MACHINE
    by = {a.sid: a for a in found}
    assert by[f"{MACHINE}-1001"].profile_path == r"C:\Users\tester"
    other = by["S-1-5-21-4444444444-5555555555-6666666666-1105"]
    assert (
        other.kind == "profile"
        and other.name == ""
        and other.extra["profile_folder"] == "domain.acct"
    )
    assert "S-1-5-18" in by  # well-known: listed, never given a made-up name


def test_computer_name_follows_the_current_control_set() -> None:
    assert accounts.computer_name(regf.Hive(system_hive(2))) == "TEST-PC"
    assert accounts.computer_name(regf.Hive(system_hive(1))) == "OLD-NAME"


def test_passwd() -> None:
    text = (
        "root:x:0:0:root:/root:/bin/bash\n# comment\nbroken\n"
        "tester:x:1000:1000:Test,,,:/home/tester:/bin/sh\n"
    )
    got = accounts.passwd_accounts(text)
    assert [(a.name, a.sid, a.home, a.source) for a in got] == [
        ("root", "uid:0", "/root", "etc/passwd#L1"),
        ("tester", "uid:1000", "/home/tester", "etc/passwd#L4"),
    ]
    assert got[1].full_name_field == "Test"


SAMPARSE = """samparse v.20220921
(SAM) Parse SAM file for user & group mbrships

User Information
-------------------------
Username        : Administrator [500]
SID             : S-1-5-21-1111111111-2222222222-3333333333-500
Full Name       :
Login Count     : 0

Username        : tester [1001]
SID             : S-1-5-21-1111111111-2222222222-3333333333-1001
Full Name       : Test Account
Login Count     : 17
"""
PROFILELIST = """profilelist v.20200518
Path      : C:\\Users\\tester
SID       : S-1-5-21-1111111111-2222222222-3333333333-1001
LastWrite : Wed Feb  1 00:00:00 2023 (UTC)

Path      : C:\\Users\\domain.acct
SID       : S-1-5-21-4444444444-5555555555-6666666666-1105
"""


def test_regripper_output_is_read_and_cross_checked() -> None:
    found, _ = accounts.windows_accounts(regf.Hive(sam_hive()), regf.Hive(software_hive()))
    rr_u = accounts.regripper_users(SAMPARSE)
    rr_p = accounts.regripper_profiles(PROFILELIST)
    assert rr_u == {500: "Administrator", 1001: "tester"}
    xv = accounts.cross_check(found, rr_u, rr_p)
    assert xv[f"{MACHINE}-1001"] == "agree" and xv[f"{MACHINE}-500"] == "agree"
    assert xv["S-1-5-21-4444444444-5555555555-6666666666-1105"] == "agree"
    assert xv["S-1-5-18"] == "disagree"  # RegRipper's sample omits it: a difference is shown
    bad = accounts.cross_check(found, {**rr_u, 1001: "someone-else"}, rr_p)
    assert bad[f"{MACHINE}-1001"] == "disagree"
    assert accounts.cross_check(found, None, None) == {}


# -- the users step ---------------------------------------------------------------------------


def _ctx(tmp_path: Path) -> Any:
    run = tmp_path / "run"
    (run / "modules" / "users").mkdir(parents=True)
    return SimpleNamespace(run_dir=run, workdir=run / "modules" / "users")


def _vol(role: str) -> Volume:
    return Volume(0, 0, 1, "ntfs", "", role=role)


def test_users_step_lists_the_accounts_of_a_windows_system(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path)
    hives = {"SAM": sam_hive(), "SOFTWARE": software_hive(), "SYSTEM": system_hive()}

    def copy_out(c: Any, vol: Volume, path: str, name: str) -> Path | None:
        if name not in hives:
            return None  # the accounts' own hives (task 4I.26) are not on this volume
        p = c.workdir / f"records-v{vol.index}" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(hives[name])
        return p

    monkeypatch.setattr(users, "_copy_out", copy_out)
    monkeypatch.setattr(users.shutil, "which", lambda _n: None)  # no RegRipper here
    counts: Counter[str] = Counter()
    rows, names = users.account_rows(ctx, _vol("windows_system"), counts)
    kinds = Counter(r["artifact_type"] for r in rows)
    assert kinds == {"computer_identity": 1, "account": 4}  # 2 local, 2 from ProfileList
    ident = next(r for r in rows if r["artifact_type"] == "computer_identity")
    assert ident["label"] == "TEST-PC" and ident["owner_sid"] == MACHINE
    tester = next(r for r in rows if r.get("label") == "tester")
    assert tester["owner_sid"] == f"{MACHINE}-1001"
    assert "not of the person" in tester["message"] and "(TEST-PC)" in tester["message"]
    assert (
        tester["source_record"]
        == r"modules/users/records-v0/SAM#SAM\Domains\Account\Users\000003E9"
    )
    assert json.loads(tester["text"])["linked_online_account"] == "tester@example.invalid"
    assert tester["datetime"] == CREATED
    assert names[f"{MACHINE}-1001"] == ("tester", "the SAM of TEST-PC")
    assert counts["accounts"] == 4 and counts["accounts_regripper_missing"] == 1


def test_a_damaged_hive_is_reported_not_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _ctx(tmp_path)

    def copy_out(c: Any, vol: Volume, path: str, name: str) -> Path:
        p = c.workdir / name
        p.write_bytes(b"not a hive" * 1000)
        return p

    monkeypatch.setattr(users, "_copy_out", copy_out)
    rows, names = users.account_rows(ctx, _vol("windows_system"), Counter())
    assert {r["artifact_type"] for r in rows} == {"account_records_unreadable"}
    assert names == {}


def test_a_storage_volume_says_where_its_accounts_are_named(tmp_path: Path) -> None:
    rows, names = users.account_rows(_ctx(tmp_path), _vol("storage"), Counter())
    assert [r["artifact_type"] for r in rows] == ["accounts_not_on_volume"]
    assert "computers it was used with" in rows[0]["message"] and names == {}


def test_case_database_names_the_owner_of_each_file(tmp_path: Path) -> None:
    from test_findings_support import build_run  # noqa: PLC0415

    run = tmp_path / "R-1"
    run.mkdir()
    build_run(run)
    rows = [json.loads(x) for x in (run / "findings.jsonl").read_text().splitlines()]
    owned = next(r for r in rows if r["artifact_type"] == "file_entry")
    sid = f"{MACHINE}-1001"
    owned["owner_sid"] = sid
    acct = {**rows[0], "finding_id": "F-999999", "artifact_type": "account", "category": "users",
            "owner_sid": sid, "label": "tester", "path": None, "inode_ref": "v0:accounts",
            "message": "Account 'tester' ..."}  # fmt: skip
    (run / "findings.jsonl").write_text(
        "".join(
            json.dumps({k: v for k, v in r.items() if v is not None}) + "\n" for r in [*rows, acct]
        )
    )
    db = export_sqlite.build(run)
    import sqlite3  # noqa: PLC0415

    con = sqlite3.connect(db)
    got = con.execute("SELECT owner_account FROM v_files WHERE owner_sid = ?", (sid,)).fetchall()
    assert got and all(g[0] == "tester" for g in got)
    assert con.execute("SELECT COUNT(*) FROM v_accounts WHERE label = 'tester'").fetchone()[0] == 1
    # The report lists the account in a table made by code, with no model involved.
    from evidence_report import inputs, render  # noqa: PLC0415

    with inputs.CaseDB(db) as cdb:
        section = render._results(cdb, [], "no model in this test")
    text = "\n".join(b.md() for b in section.blocks)
    assert "| Account | tester | " + sid in text
    assert "not who used it" in text


def test_every_account_row_passes_the_findings_schema(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from forensic_analyze import findings  # noqa: PLC0415

    ctx = _ctx(tmp_path)
    # A SAM whose Account key has no V value: the computer's SID cannot be read.
    tester = w.key("000003E9", [("V", w.REG_BINARY, _user_v("tester", ""))])
    account = w.key("Account", subkeys=[w.key("Users", subkeys=[tester])])
    no_sid = w.hive(
        w.key("ROOT", subkeys=[w.key("SAM", subkeys=[w.key("Domains", subkeys=[account])])])
    )
    files = {"SAM": no_sid, "SOFTWARE": software_hive(), "SYSTEM": system_hive(),
             "passwd": b"tester:x:1000:1000::/home/tester:/bin/sh\n"}  # fmt: skip

    import activity_hives  # noqa: PLC0415 - task 4I.26: device and activity rows too

    files["SYSTEM"] = activity_hives.system_hive()

    def copy_out(c: Any, vol: Volume, path: str, name: str) -> Path:
        p = c.workdir / name
        if name.startswith("NTUSER-"):
            p.write_bytes(activity_hives.ntuser_hive())
        elif name.startswith("UsrClass-"):
            p.write_bytes(activity_hives.usrclass_hive())
        else:
            p.write_bytes(files[name])
        return p

    monkeypatch.setattr(users, "_copy_out", copy_out)
    rows: list[dict] = []
    for role in ("windows_system", "linux_system", "storage"):
        got, _ = users.account_rows(ctx, _vol(role), Counter())
        rows += got
    base = {"finding_id": "F-000001", "run_id": "R-20261130T120000Z-abcdef", "evidence_id": "E-1",
            "evidence_sha256": "0" * 64}  # fmt: skip
    for r in rows:
        errors = findings.validate_row({**base, **{k: v for k, v in r.items() if v is not None}})
        assert errors == [], (r["message"], errors)
    kinds = {r["artifact_type"] for r in rows}
    assert {"usb_device", "usb_device_time", "mounted_device", "folder_browsed"} <= kinds
    nosid = next(r for r in rows if r.get("label") == "tester" and "RID 1001" in r["message"])
    assert "owner_sid" not in {k for k, v in nosid.items() if v is not None}
    linux = next(r for r in rows if r.get("parser") == "airlock.passwd")
    assert "user ID 1000" in linux["message"] and linux.get("owner_sid") is None
