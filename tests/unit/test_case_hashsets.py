"""Case hash lists (task 4H.1): a plain list of MD5, SHA-1 or SHA-256 values is imported with
``forensic-import --case-hashes``, kept apart from the malware and known-software sets, and a
match is a ``case_hash`` row that names the list and is never called malware.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
from pathlib import Path

import pytest
from test_findings_support import base_row, write_parts
from test_module_images import media_ctx, run_dir, stage_inventory  # noqa: F401

from airlock_hashsets import caselist, triage
from airlock_hashsets import config as hcfg
from airlock_provision import cli as provision_cli
from evidence_report import inputs, mapreduce, render
from forensic_analyze import export_sqlite, findings
from forensic_analyze.modules import malware

ON_LIST = b"neutral test bytes that are on the case list\n"
OTHER = b"neutral test bytes that are on no list\n"


def digest(data: bytes, algorithm: str = "sha256") -> str:
    return hashlib.new(algorithm, data).hexdigest()


def write_list(path: Path, *values: str) -> Path:
    path.write_text("".join(f"{v}\n" for v in values), encoding="ascii")
    return path


# --------------------------------------------------------------------------- import


@pytest.mark.parametrize("algorithm", ["md5", "sha1", "sha256"])
def test_import_plain_list_of_each_kind(airlock_env: Path, tmp_path: Path, algorithm: str):
    value = digest(ON_LIST, algorithm)
    src = tmp_path / "Agency list 7.txt"
    src.write_bytes(
        b"\xef\xbb\xbf# from the agency\r\n\r\n"
        + value.upper().encode()
        + b"\r\n"
        + value.encode()
        + b"\n"
        + b"0" * len(value)
        + b"\n"
    )
    done = caselist.import_list(src)
    assert done.set_id == "Agency-list-7" and done.name == "Agency list 7"
    assert done.algorithm == algorithm and done.count == 2  # the repeated value is stored once
    assert done.source_sha256 == digest(src.read_bytes()) and done.source_name == src.name
    folder = airlock_env / "state" / "case-hashsets" / "Agency-list-7"
    assert done.path == folder / "hashes.sqlite"
    meta = json.loads((folder / "set.json").read_text())
    assert meta["count"] == 2 and meta["algorithm"] == algorithm
    assert not [p for p in folder.parent.iterdir() if p.name.startswith(".")]
    sets, problems = caselist.load_sets()
    assert sets == [done] and problems == []
    with caselist.CaseDb(done) as db:
        files = {
            "a": {a: digest(ON_LIST, a) for a in ("md5", "sha1", "sha256")},
            "b": {a: digest(OTHER, a) for a in ("md5", "sha1", "sha256")},
            "c": {"md5": "", "sha1": "", "sha256": ""},
        }
        assert db.lookup(files) == {"a"}


@pytest.mark.parametrize(
    ("content", "said"),
    [
        (b'{"value": [{"MD5": "' + b"a" * 32 + b'"}]}', "JSON"),
        (b"[\n" + b"a" * 32 + b"\n]", "JSON"),
        (b'"SHA-1","MD5","CRC32","FileName"\n', "NSRL RDS 2"),
        (b"SQLite format 3\x00" + b"\x00" * 64, "SQLite database"),
        (b"PK\x03\x04" + b"\x00" * 30, "compressed archive"),
        (b"HASH\x00\x01\x02" + b"a" * 32, "binary file"),
        (b"<?xml version='1.0'?><hashes/>", "XML"),
        (b"%%%% HASHDEEP-1.0\n", "hashdeep"),
        (b"a" * 32 + b"  holiday.jpg\n", "checksum-tool output"),
        (b"MD5 (holiday.jpg) = " + b"a" * 32 + b"\n", "BSD-style"),
        (b"md5,name\n" + b"a" * 32 + b",x\n", "several columns"),
        (b"a" * 32 + b"\tx\n", "several columns"),
    ],
)
def test_other_formats_are_refused_by_name(
    airlock_env: Path, tmp_path: Path, content: bytes, said: str
):
    src = tmp_path / "list.dat"
    src.write_bytes(content)
    with pytest.raises(caselist.CaseListError, match=said) as err:
        caselist.import_list(src, "x")
    assert "not a plain hash list" in str(err.value)
    assert caselist.load_sets() == ([], [])
    assert not list((airlock_env / "state").glob("case-hashsets/*"))


@pytest.mark.parametrize(
    ("lines", "said"),
    [
        (["a" * 32, "b" * 40], "line 2 is a SHA-1, but the list started with MD5"),
        (["a" * 64, "b" * 63], "line 2 is 63 hexadecimal digits"),
        (["a" * 32, "not a hash"], "line 2 is not a hash"),
        (["a" * 31], "holds no MD5, SHA-1 or SHA-256 values"),
        (["# only a comment"], "holds no MD5, SHA-1 or SHA-256 values"),
        ([], "holds no MD5, SHA-1 or SHA-256 values"),
        (["a" * 32, "b" * 5000], "line 2 is too long"),
        (["a" * 32, "caf\u00e9"], "line 2 is not plain text"),
    ],
)
def test_bad_lines_are_refused_and_nothing_is_kept(
    airlock_env: Path, tmp_path: Path, lines: list[str], said: str
):
    src = tmp_path / "list.txt"
    src.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    with pytest.raises(caselist.CaseListError, match=said):
        caselist.import_list(src)
    assert not list((airlock_env / "state").glob("case-hashsets/*"))


def test_names_replace_and_remove(airlock_env: Path, tmp_path: Path):
    src = write_list(tmp_path / "one.txt", "a" * 32)
    first = caselist.import_list(src, "Op \x1b[31mRed\u202e / 2026")
    assert first.set_id == "Op-31mRed-2026" and first.name == "Op [31mRed / 2026"
    with pytest.raises(caselist.CaseListError, match="already imported"):
        caselist.import_list(src, first.name)
    bigger = write_list(tmp_path / "two.txt", "a" * 40, "b" * 40)
    again = caselist.import_list(bigger, first.name, replace=True)
    assert again.algorithm == "sha1" and again.count == 2
    with pytest.raises(caselist.CaseListError, match="no letters or digits"):
        caselist.import_list(src, "../..")
    for bad in ("../x", "", "nope"):
        with pytest.raises(caselist.CaseListError, match="no imported case hash list"):
            caselist.remove(bad)
    caselist.remove(again.set_id)
    assert caselist.load_sets() == ([], [])


def test_damaged_list_is_a_problem_not_a_pass(airlock_env: Path, tmp_path: Path):
    done = caselist.import_list(write_list(tmp_path / "ok.txt", digest(ON_LIST)))
    (done.path.parent / "set.json").write_text("{", encoding="utf-8")
    sets, problems = caselist.load_sets()
    assert sets == [] and "damaged" in problems[0]
    cfg = hcfg.load()
    assert cfg.case == [] and any("damaged" in p for p in cfg.problems)


def test_unreadable_store_is_a_problem(airlock_env: Path):
    (airlock_env / "state" / "case-hashsets").write_text("not a folder", encoding="utf-8")
    sets, problems = caselist.load_sets()
    assert sets == [] and "cannot be read" in problems[0]


# --------------------------------------------------------------------------- triage


def test_triage_marks_case_list_files_and_keeps_them_apart(airlock_env: Path, tmp_path: Path):
    files = tmp_path / "files"
    files.mkdir()
    (files / "a.bin").write_bytes(ON_LIST)
    (files / "b.bin").write_bytes(OTHER)
    one = caselist.import_list(write_list(tmp_path / "l1.txt", digest(ON_LIST)), "Agency list")
    two = caselist.import_list(write_list(tmp_path / "l2.txt", digest(ON_LIST, "md5")), "Case 12")
    caselist.import_list(write_list(tmp_path / "l3.txt", "f" * 40), "Unrelated")
    cfg = hcfg.load()
    assert [s.name for s in cfg.sets() if s.kind == "case"] == [
        "Agency list",
        "Case 12",
        "Unrelated",
    ]
    out = airlock_env / "output" / "triage.csv"
    work = airlock_env / "work"
    results = triage.triage_paths(
        sorted(files.iterdir()), out, runner=triage.plain_runner(work), workdir=work
    )
    a, b = results
    assert a.verdict == "case_match" and b.verdict == "no_match"
    assert [(m.kind, m.hashset_name, m.match_algorithm) for m in a.case] == [
        ("case_hash_hit", "Agency list", "sha256"),
        ("case_hash_hit", "Case 12", "md5"),
    ]
    assert a.case[0].hashset_version == f"sha256 {one.source_sha256[:16]}"
    assert not a.flagged and a.matches == [] and b.case == []  # never a malware match
    with open(out, encoding="utf-8-sig", newline="") as fh:
        rows = {Path(r["path"]).name: r for r in csv.DictReader(fh)}
    assert rows["a.bin"]["case_hits"] == "Agency list | Case 12"
    assert rows["a.bin"]["verdict"] == "case_match" and rows["a.bin"]["hash_hits"] == ""
    assert rows["b.bin"]["case_hits"] == ""
    ev = json.loads((airlock_env / "session" / "current.log").read_text().splitlines()[-1])
    assert ev["event"] == "hash_triage" and ev["counts"]["case_match"] == 1
    assert ev["counts"]["case_hash_hits"] == 2 and ev["counts"]["flagged"] == 0
    used = {s["name"]: s for s in ev["hashsets"] if s["kind"] == "case"}
    assert set(used) == {"Agency list", "Case 12", "Unrelated"}
    assert used["Case 12"]["case_list"]["source_sha256"] == two.source_sha256


def test_unreadable_list_is_reported_not_silently_skipped(airlock_env: Path, tmp_path: Path):
    done = caselist.import_list(write_list(tmp_path / "l.txt", digest(ON_LIST)), "Broken")
    done.path.write_bytes(b"not a database")
    f = tmp_path / "a.bin"
    f.write_bytes(ON_LIST)
    work = airlock_env / "work"
    run = triage.triage_run(
        [f], airlock_env / "output" / "t.csv", runner=triage.plain_runner(work), workdir=work
    )
    assert any("case hash list not used" in w and "Broken" in w for w in run.warnings)
    assert not [s for s in run.sets_used if s["kind"] == "case"]


# --------------------------------------------------------------------------- findings


def test_module_rows_name_the_list_and_never_say_malware(
    run_dir: Path,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    on, off = tmp_path / "on.bin", tmp_path / "off.bin"
    on.write_bytes(ON_LIST)
    off.write_bytes(OTHER)
    done = caselist.import_list(write_list(tmp_path / "l.txt", digest(ON_LIST)), "Agency list")
    caselist.import_list(write_list(tmp_path / "m.txt", "e" * 32), "Empty handed")
    stage_inventory(run_dir, {"/Users/u/on.bin": on, "/Users/u/off.bin": off}, monkeypatch)
    ctx, rows = media_ctx(run_dir, "malware")
    res = malware.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert res.counts["case_match"] == 1 and res.counts["case_hash_hits"] == 1
    assert not [k for k in res.counts if k.startswith("case:")]

    case_rows = [r for r in rows if r["category"] == "case_hash"]
    (hit,) = [r for r in case_rows if r["artifact_type"] == "case_hash_hit"]
    assert hit["path"] == "/Users/u/on.bin" and hit["sha256"] == digest(ON_LIST)
    assert hit["hashset_name"] == "Agency list" and hit["match_algorithm"] == "sha256"
    assert hit["hashset_version"] == done.version and hit["derivation"] == "observed"
    assert hit["message"].startswith("On case hash list Agency list: the file's SHA-256")
    status = {r["hashset_name"]: r for r in case_rows if r["artifact_type"] == "hashset_status"}
    assert set(status) == {"Agency list", "Empty handed"}
    assert f"list file SHA-256 {done.source_sha256}" in status["Agency list"]["message"]
    assert status["Agency list"]["message"].endswith(": 1 on the list.")
    assert "(1 MD5 values;" in status["Empty handed"]["message"]
    assert status["Empty handed"]["message"].endswith(": 0 on the list.")
    assert len(case_rows) == 3
    # Never "malware": not as a category, and not in what a case-list row says. (The module
    # that makes the rows is named malware; its name shows only in the raw-output path.)
    assert not [r for r in rows if r["category"] == "malware"]
    said = ("category", "artifact_type", "message", "label", "hashset_name", "parser")
    for r in case_rows:
        assert "malware" not in " ".join(str(r.get(k, "")) for k in said).lower(), r
    assert not [r for r in rows if r["category"] != "case_hash" and r.get("path") == hit["path"]]


def test_view_and_report_put_case_lists_first(tmp_path: Path, airlock_env: Path):
    del airlock_env
    assert next(iter(mapreduce.CATEGORY_PLAN)) == "case_hash"
    assert mapreduce.CATEGORY_PLAN["case_hash"][:2] == ("v_hash_hits", "Case hash list matches")
    assert "case_hash" in findings.load_schema()["properties"]["category"]["enum"]
    write_parts(
        tmp_path,
        {
            "malware": [
                base_row(category="malware", message="mw", label="x"),
                base_row(
                    category="case_hash",
                    artifact_type="case_hash_hit",
                    message="on-list",
                    hashset_name="Agency <b>list</b>",
                ),
                base_row(
                    category="case_hash",
                    artifact_type="hashset_status",
                    message="Checked 2 files against case hash list Agency: 1 on the list.",
                    hashset_name="Agency <b>list</b>",
                ),
                base_row(category="hash", artifact_type="nsrl_known_good", message="known"),
            ]
        },
    )
    findings.merge(tmp_path, ["malware"])
    db_path = export_sqlite.build(tmp_path)
    con = sqlite3.connect(db_path)
    try:
        got = [r[0] for r in con.execute("SELECT category FROM v_hash_hits")]
    finally:
        con.close()
    assert got == ["malware", "case_hash", "case_hash", "hash"]
    with inputs.CaseDB(db_path) as db:
        section = render._results(db, [], "local model not available")
    table = section.blocks[1]
    assert isinstance(table, render.Table) and table.headers[0] == "Case hash list"
    assert table.rows == [
        ["Agency <b>list</b>", "Checked 2 files against case hash list Agency: 1 on the list."]
    ]
    assert "&lt;b&gt;" in table.html() and "<b>list" not in table.html()


# --------------------------------------------------------------------------- forensic-import


def test_forensic_import_case_hashes(
    airlock_env: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    src = write_list(tmp_path / "agency.txt", digest(ON_LIST), "c" * 64)
    assert provision_cli.main_import(["--list-case-hashes"]) == 0
    assert "no case hash lists are imported" in capsys.readouterr().out
    assert provision_cli.main_import(["--case-hashes", str(src), "--name", "Agency A"]) == 0
    out = capsys.readouterr().out
    assert "imported case hash list 'Agency A' (2 sha256 values" in out
    assert digest(src.read_bytes()) in out and "--remove-case-hashes Agency-A" in out
    events = [
        json.loads(line)
        for line in (airlock_env / "session" / "current.log").read_text().splitlines()
    ]
    done = [e for e in events if e["event"] == "case_hashes_imported"][-1]
    assert done["source_sha256"] == digest(src.read_bytes()) and done["count"] == 2

    assert provision_cli.main_import(["--case-hashes", str(src), "--name", "Agency A"]) == 1
    assert (
        "refused: a case hash list named 'Agency-A' is already imported" in capsys.readouterr().err
    )
    bad = tmp_path / "export.json"
    bad.write_text('{"odata.metadata": "x"}', encoding="utf-8")
    assert provision_cli.main_import(["--case-hashes", str(bad)]) == 1
    assert "refused: export.json is JSON" in capsys.readouterr().err
    assert provision_cli.main_import(["--case-hashes", str(tmp_path / "missing.txt")]) == 1
    assert "refused: cannot read" in capsys.readouterr().err

    assert provision_cli.main_import(["--list-case-hashes"]) == 0
    assert "Agency-A: Agency A: 2 sha256 values" in capsys.readouterr().out
    assert provision_cli.main_import(["--remove-case-hashes", "Agency-A"]) == 0
    assert caselist.load_sets() == ([], [])
    assert provision_cli.main_import(["--remove-case-hashes", "Agency-A"]) == 1
    with pytest.raises(SystemExit):
        provision_cli.main_import(["--name", "x"])
