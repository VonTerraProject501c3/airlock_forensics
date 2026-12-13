"""Tests for case.sqlite (4D.5): table, indexes, and the seven views."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from test_findings_support import base_row, build_run, write_parts

from forensic_analyze import export_sqlite, findings


def query(db: Path, sql: str) -> list[tuple[object, ...]]:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        return con.execute(sql).fetchall()
    finally:
        con.close()


def ids(db: Path, view: str) -> list[str]:
    return [r[0] for r in query(db, f"SELECT finding_id FROM {view}")]  # noqa: S608


def test_table_has_one_column_per_field_in_order(tmp_path: Path) -> None:
    build_run(tmp_path)
    db = export_sqlite.build(tmp_path)
    cols = [r[1] for r in query(db, "PRAGMA table_info(findings)")]
    assert cols == list(findings.FIELDS)
    indexes = {r[1] for r in query(db, "PRAGMA index_list(findings)")}
    assert {"idx_findings_datetime", "idx_findings_category"} <= indexes
    views = {r[0] for r in query(db, "SELECT name FROM sqlite_master WHERE type = 'view'")}
    assert views == set(export_sqlite.VIEWS)
    assert query(db, "PRAGMA user_version") == [(findings.SCHEMA_VERSION,)]
    assert query(db, "PRAGMA application_id") == [(export_sqlite.APPLICATION_ID,)]


def test_rows_match_findings_exactly(tmp_path: Path) -> None:
    res = build_run(tmp_path)
    db = export_sqlite.build(tmp_path)
    con = sqlite3.connect(db)
    con.row_factory = sqlite3.Row
    got = con.execute("SELECT rowid, * FROM findings ORDER BY rowid").fetchall()
    con.close()
    rows = list(findings.iter_findings(tmp_path))
    assert len(got) == len(rows) == res.count
    for n, (sql_row, row) in enumerate(zip(got, rows, strict=True), 1):
        assert sql_row["rowid"] == n
        for name in findings.FIELDS:
            value = row.get(name)
            if isinstance(value, bool):
                value = int(value)
            assert sql_row[name] == value, (row["finding_id"], name)
    info = dict(query(db, "SELECT key, value FROM export_info"))
    assert info["findings_sha256"] == res.sha256
    assert info["row_count"] == str(res.count)


def test_views(tmp_path: Path) -> None:
    write_parts(
        tmp_path,
        {
            "inventory": [
                base_row(message="t-late", datetime="2024-01-01T00:00:01Z", allocated=True),
                base_row(message="t-whole", datetime="2024-01-01T00:00:00Z", allocated=False),
                base_row(message="t-half", datetime="2024-01-01T00:00:00.5Z"),
                base_row(message="t-tenth", datetime="2024-01-01T00:00:00.05Z"),
                base_row(message="t-zeros", datetime="2024-01-01T00:00:00.000Z"),
                base_row(message="no-time"),
            ],
            "recycle_bin": [base_row(category="recycle_bin", message="rb")],
            "deletion_history": [base_row(category="deletion", message="del")],
            "malware": [
                base_row(category="malware", message="mw"),
                base_row(category="hash", message="hs"),
                # An ssdeep similarity hit has a label and a score: not a screening result.
                base_row(
                    category="malware",
                    artifact_type="hash_hit",
                    message="ssdeep",
                    label="known-sample",
                    score=0.8,
                    threshold=0.5,
                ),
            ],
            "images": [
                base_row(
                    category="images",
                    artifact_type="screen_labels",
                    message="img",
                    label="flagged",
                    score=0.9,
                ),
                base_row(
                    category="video",
                    artifact_type="carved_media_removed",
                    message="vid",
                    sensitive_flag=True,
                ),
                # A media row that is not a screening result never counts as a flag.
                base_row(
                    category="images",
                    artifact_type="image_metadata",
                    message="meta",
                    score=0.4,
                    label="x",
                ),
                base_row(category="audio", message="aud", sensitive_flag=False),
                base_row(category="documents", message="doc", label="yara-rule"),
            ],
            "xval": [
                base_row(category="xval", message="dis", xval_status="disagree"),
                base_row(category="xval", message="agr", xval_status="agree"),
            ],
        },
    )
    findings.merge(
        tmp_path, ["inventory", "recycle_bin", "deletion_history", "malware", "images", "xval"]
    )
    db = export_sqlite.build(tmp_path)

    def msgs(view: str) -> list[str]:
        return [r[0] for r in query(db, f"SELECT message FROM {view}")]  # noqa: S608

    assert msgs("v_timeline") == ["t-whole", "t-zeros", "t-tenth", "t-half", "t-late"]
    assert msgs("v_deleted") == ["t-whole", "del"]
    assert msgs("v_recycle_bin") == ["rb"]
    assert msgs("v_media") == ["img", "vid", "meta", "aud"]
    assert msgs("v_hash_hits") == ["mw", "hs", "ssdeep"]
    assert msgs("v_flags") == ["img", "vid"]
    assert msgs("v_disagreements") == ["dis"]


def test_hostile_text_round_trips(tmp_path: Path) -> None:
    res = build_run(tmp_path)
    db = export_sqlite.build(tmp_path)
    rows = {r["finding_id"]: r for r in findings.iter_findings(tmp_path)}
    for fid, path, b64, message in query(
        db, "SELECT finding_id, path, path_b64, message FROM findings"
    ):
        assert path == rows[fid].get("path")
        assert b64 == rows[fid].get("path_b64")
        assert message == rows[fid]["message"]
    assert res.count == len(rows)


def test_rebuild_replaces_file_and_cleans_up(tmp_path: Path) -> None:
    build_run(tmp_path)
    export_sqlite.build(tmp_path)
    db = export_sqlite.build(tmp_path)
    assert db == tmp_path / "case.sqlite"
    assert not list(tmp_path.glob(".case.sqlite.*"))


def test_invalid_findings_leave_no_database(tmp_path: Path) -> None:
    (tmp_path / "findings.jsonl").write_text('{"message":"x"}\n', encoding="utf-8")
    with pytest.raises(findings.SchemaError):
        export_sqlite.build(tmp_path)
    assert not (tmp_path / "case.sqlite").exists()
    assert not list(tmp_path.glob(".case.sqlite*"))
    assert export_sqlite.main([str(tmp_path)]) == 1
    assert export_sqlite.main([]) == 2


# ----- v_files (4H.3): one row per file, gathered from its scattered rows -----

FILE_A = {"path": "/Users/a/photo.JPG", "filename": "photo.JPG"}
FILE_B = {"path": "/Users/a/tool.exe", "filename": "tool.exe"}
SHA_A, SHA_B = "a" * 64, "b" * 64


def _files_run(run: Path) -> Path:
    write_parts(
        run,
        {
            "inventory": [
                # Two parsers list the same file: still one row.
                base_row(
                    **FILE_A,
                    message="File, allocated. Listed by The Sleuth Kit (fls).",
                    inode_ref="v0:64-1",
                    size_bytes=1234,
                    allocated=True,
                    owner_sid="S-1-5-21-1-2-3-1001",
                ),
                base_row(
                    **FILE_A,
                    message="File, allocated. Listed by Dissect.",
                    parser="dissect.ntfs",
                    inode_ref="v0:64-1",
                    size_bytes=1234,
                    allocated=True,
                ),
                base_row(
                    **FILE_B,
                    message="File, deleted (metadata entry not allocated). Listed by Dissect.",
                    inode_ref="v0:70-3",
                    size_bytes=10,
                    allocated=False,
                ),
                # The same path under another metadata entry is another file.
                base_row(
                    **FILE_B,
                    message="File, allocated. Listed by Dissect.",
                    inode_ref="v0:71-1",
                    size_bytes=20,
                    allocated=True,
                ),
                base_row(
                    path="/Users/a",
                    filename="a",
                    message="Directory, allocated. Listed by Dissect.",
                    inode_ref="v0:40-1",
                    allocated=True,
                ),
                base_row(
                    path="/Users/a/photo.JPG:Zone.Identifier",
                    filename="photo.JPG:Zone.Identifier",
                    message="Alternate data stream, allocated. Listed by Dissect.",
                    inode_ref="v0:64-1",
                    allocated=True,
                ),
                base_row(message="A note with no path", artifact_type="parser_note"),
            ],
            "users": [
                # Names a path only: adds to no file and makes none.
                base_row(
                    category="users",
                    artifact_type="lnk_file",
                    message="Shortcut target",
                    path="/Users/a/gone.docx",
                    filename="gone.docx",
                ),
            ],
            "malware": [
                base_row(
                    **FILE_A,
                    category="hash",
                    artifact_type="nsrl_known_good",
                    message="Known software",
                    inode_ref="v0:64-1",
                    sha256=SHA_A,
                    md5="c" * 32,
                    hashset_name="NSRL",
                ),
                base_row(
                    **FILE_B,
                    category="malware",
                    artifact_type="hash_hit",
                    message="Hit",
                    inode_ref="v0:70-3",
                    sha256=SHA_B,
                    hashset_name="sample-set",
                ),
                base_row(
                    **FILE_B,
                    category="case_hash",
                    artifact_type="case_hash_hit",
                    message="On case hash list",
                    inode_ref="v0:70-3",
                    sha256=SHA_B,
                    hashset_name="agency list",
                ),
            ],
            "images": [
                base_row(
                    **FILE_A,
                    category="images",
                    artifact_type="screen_nudity",
                    message="screen",
                    derivation="ai_generated",
                    inode_ref="v0:64-1",
                    label="nudity (detector)",
                    model_id="screen-model",
                    model_sha256="f" * 64,
                    prompt_sha256="9" * 64,
                    score=0.1,
                    threshold=0.5,
                    sensitive_flag=False,
                ),
                base_row(
                    **FILE_A,
                    category="images",
                    artifact_type="screen_labels",
                    message="screen",
                    derivation="ai_generated",
                    inode_ref="v0:64-1",
                    label="weapons",
                    model_id="screen-model",
                    model_sha256="f" * 64,
                    prompt_sha256="9" * 64,
                    score=0.9,
                    threshold=0.5,
                    sensitive_flag=True,
                ),
                base_row(
                    **FILE_A,
                    category="images",
                    artifact_type="ai_image_description",
                    message="AI-generated image description (triage, not evidence)",
                    derivation="ai_generated",
                    inode_ref="v0:64-1",
                    text="A rifle on a table.",
                    model_id="model-q4",
                    model_sha256="d" * 64,
                    prompt_sha256="e" * 64,
                ),
            ],
            "timeline": [
                # The file system timeline names the entry without its sequence number.
                base_row(
                    **FILE_A,
                    category="timeline",
                    artifact_type="fs_time",
                    message="time",
                    inode_ref="v0:64",
                    datetime="2024-03-01T10:00:00Z",
                    timestamp_desc="Creation Time",
                    tz_basis="utc",
                ),
                base_row(
                    **FILE_A,
                    category="timeline",
                    artifact_type="fs_time",
                    message="time",
                    inode_ref="v0:64",
                    datetime="2024-03-02T10:00:00Z",
                    timestamp_desc="Content Modification Time",
                    tz_basis="utc",
                ),
                base_row(
                    **FILE_A,
                    category="timeline",
                    artifact_type="fs_time",
                    message="time",
                    inode_ref="v0:64",
                    datetime="2020-01-01T00:00:00Z",
                    timestamp_desc="Creation Time ($FILE_NAME)",
                    tz_basis="utc",
                ),
            ],
        },
    )
    findings.merge(run, ["inventory", "users", "malware", "images", "timeline"])
    return export_sqlite.build(run)


def _files(db: Path) -> list[sqlite3.Row]:
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        return con.execute("SELECT * FROM v_files").fetchall()
    finally:
        con.close()


def test_v_files_has_one_row_per_listed_file(tmp_path: Path) -> None:
    rows = _files(_files_run(tmp_path))
    assert [(r["path"], r["inode_ref"]) for r in rows] == [
        ("/Users/a/photo.JPG", "v0:64-1"),
        ("/Users/a/tool.exe", "v0:70-3"),
        ("/Users/a/tool.exe", "v0:71-1"),
        ("/Users/a", "v0:40-1"),
        ("/Users/a/photo.JPG:Zone.Identifier", "v0:64-1"),
    ]
    assert [r["file_id"] for r in rows] == [1, 2, 3, 4, 5]
    assert [r["kind"] for r in rows] == ["file", "file", "file", "directory", "stream"]
    assert [r["extension"] for r in rows] == ["jpg", "exe", "exe", None, "identifier"]
    assert [r["deleted"] for r in rows] == [0, 1, 0, 0, 0]


def test_v_files_gathers_a_files_rows(tmp_path: Path) -> None:
    db = _files_run(tmp_path)
    photo, old_tool, new_tool = _files(db)[:3]
    assert photo["size_bytes"] == 1234
    assert photo["owner_sid"] == "S-1-5-21-1-2-3-1001"
    assert (photo["created"], photo["modified"]) == ("2024-03-01T10:00:00Z", "2024-03-02T10:00:00Z")
    assert photo["accessed"] is None
    assert photo["metadata_changed"] is None
    assert (photo["sha256"], photo["md5"]) == (SHA_A, "c" * 32)
    assert (photo["hash_result"], photo["hash_sets"]) == ("known", "NSRL")
    assert (photo["sensitive_flag"], photo["flag_labels"]) == (1, "weapons")
    # The description is AI output: the row says so and carries the model and prompt hashes.
    assert photo["ai_description"] == "A rifle on a table."
    assert photo["ai_model_id"] == "model-q4"
    assert (photo["ai_model_sha256"], photo["ai_prompt_sha256"]) == ("d" * 64, "e" * 64)
    by_id = {r[0]: r[1] for r in query(db, "SELECT finding_id, artifact_type FROM findings")}
    assert by_id[photo["ai_finding_id"]] == "ai_image_description"
    ids_ = photo["finding_ids"].split(" ")
    assert len(ids_) == photo["finding_count"] == 9
    assert ids_ == sorted(ids_)
    assert {by_id[i] for i in ids_} >= {"file_entry", "nsrl_known_good", "fs_time", "screen_labels"}
    # A case list match outranks a malware-set hit; both sets are named.
    assert old_tool["hash_result"] == "case_match"
    assert old_tool["hash_sets"] == "agency list; sample-set"
    assert old_tool["size_bytes"] == 10
    # The file that now has the same path shares none of the deleted file's results.
    assert new_tool["hash_result"] is None
    assert new_tool["sha256"] is None
    assert new_tool["finding_count"] == 1
    assert new_tool["sensitive_flag"] is None
    assert new_tool["ai_description"] is None


def test_v_files_comes_only_from_findings(tmp_path: Path) -> None:
    """Every finding ID in v_files is a row of findings, and every listed file's own row is
    in it: the view adds nothing and findings.jsonl stays the system of record."""
    db = _files_run(tmp_path)
    known = set(ids(db, "findings"))
    listed: set[str] = set()
    for row in _files(db):
        listed |= set(row["finding_ids"].split(" "))
    assert listed <= known
    entries = {r[0] for r in query(db, "SELECT finding_id FROM findings WHERE path IS NOT NULL")}
    lnk = {r[0] for r in query(db, "SELECT finding_id FROM findings WHERE category = 'users'")}
    assert listed == entries - lnk
    assert query(db, "SELECT count(*) FROM files WHERE path = '/Users/a/gone.docx'") == [(0,)]
    # No temporary table is left in the file.
    tables = {r[0] for r in query(db, "SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert tables == {
        "findings",
        "export_info",
        "files",
        "case_accounts",
        "case_runs",
        "case_clues",
        "case_devices",
        "case_volume_links",
        "recycle_carved_matches",
        "texts",  # task 4L.3: the extracted text, and its full-text index's own tables
        "texts_fts",
        "texts_fts_config",
        "texts_fts_data",
        "texts_fts_docsize",
        "texts_fts_idx",
    }


def test_v_files_is_the_same_for_the_same_findings(tmp_path: Path) -> None:
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    rows_a = [tuple(r) for r in _files(_files_run(a))]
    rows_b = [tuple(r) for r in _files(_files_run(b))]
    assert rows_a == rows_b
    assert len(rows_a) == 5


def test_v_files_kind_follows_the_inventory_wording() -> None:
    """``kind`` is read from the first words of the inventory's message."""
    from forensic_analyze.modules import inventory  # noqa: PLC0415

    def message(**kw: object) -> str:
        obs = inventory.FileObs(inventory.TSK, 0, 5, "", {"/x"}, **kw)  # type: ignore[arg-type]
        return inventory._message(obs)

    assert message(is_dir=True).startswith("Directory,")
    assert message().startswith("File,")
    obs = inventory.FileObs(inventory.TSK, 0, 5, "ads", {"/x"})
    assert inventory._message(obs).startswith("Alternate data stream,")


@pytest.mark.parametrize(
    ("ref", "entry"),
    [("v0:64-1", "v0:64"), ("v0:64", "v0:64"), ("v1:?-2", "v1:?"), ("v0:usnjrnl", "v0:usnjrnl")],
)
def test_entry_key_drops_only_the_sequence(ref: str, entry: str) -> None:
    assert export_sqlite._entry(ref) == entry
    assert export_sqlite._entry(None) is None


@pytest.mark.parametrize(
    ("name", "kind", "ext"),
    [
        ("a.TXT", "file", "txt"),
        ("archive.tar.gz", "file", "gz"),
        (".bashrc", "file", None),
        ("noext", "file", None),
        ("folder.d", "directory", None),
        ("odd.<script>", "file", None),
        (None, "file", None),
    ],
)
def test_extension(name: str | None, kind: str, ext: str | None) -> None:
    assert export_sqlite._extension(name, kind) == ext
