"""validation/scoring.py (task 4F.3): each artifact class scored against ground truth."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest

REPO = Path(__file__).resolve().parents[2]


def _load(name: str, rel: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


scoring = _load("airlock_validation_scoring", "validation/scoring.py")

IMG_SHA = "ab" * 32


def truth() -> dict[str, Any]:
    return {
        "schema": 1,
        "set": "unit-set",
        "kind": "synthetic",
        "fs_type": "ntfs",
        "image_sha256": IMG_SHA,
        "tolerance_s": 2,
        "thresholds": {"recall_min": 1.0, "false_positives_max": 0},
        "classes": list(scoring.CLASS_ORDER),
        "files": [
            {
                "path": "/Data/live.txt",
                "state": "live",
                "times": {
                    "created": "2026-03-02T09:10:00.0004000Z",
                    "modified": "2026-04-10T16:30:00.5000000Z",
                },
            },
            {"path": "/Data/gone.txt", "state": "deleted", "times": None},
            {"path": "/Data/stomp.txt", "state": "live", "times": None},
        ],
        "recycle_bin": [
            {
                "i_path": "/$Recycle.Bin/S-1-5-21-1-2-3-1001/$IA.txt",
                "r_path": "/$Recycle.Bin/S-1-5-21-1-2-3-1001/$RA.txt",
                "r_state": "present",
                "original_path": "C:\\Users\\T\\draft.txt",
                "deleted": "2026-04-15T12:00:00.1234567Z",
                "size": 42,
            }
        ],
        "timestomp": [
            {
                "path": "/Data/stomp.txt",
                "method": "si_raw_whole",
                "detectable": True,
                "expected_patterns": ["ntfs_si_before_fn", "ntfs_si_zero_fraction"],
            },
            {
                "path": "/Data/xattr.txt",
                "method": "ntfs3g_xattr",
                "detectable": False,
                "expected_patterns": [],
            },
        ],
        "carve": [{"sha256": "cd" * 32, "size": 900, "type": "png", "from": "/Pics/a.png"}],
        "usn_records": [
            {"name": "u-del.txt", "deleted": True, "timestamp": "2026-04-12T10:00:00.1111111Z"},
            {"name": "u-new.txt", "deleted": False, "timestamp": "2026-04-12T10:00:09Z"},
        ],
    }


def entry(path: str, allocated: bool, parser: str = "tsk") -> dict[str, Any]:
    return {
        "category": "inventory",
        "artifact_type": "file_entry",
        "path": path,
        "allocated": allocated,
        "parser": parser,
    }


def good_rows() -> list[dict[str, Any]]:
    rb = "/$Recycle.Bin/S-1-5-21-1-2-3-1001"
    return [
        entry("/Data/live.txt", True),
        entry("/data/LIVE.txt", True, "dissect"),
        entry("/Data/stomp.txt", True),
        entry(f"{rb}/$IA.txt", True),
        entry(f"{rb}/$RA.txt", True),
        entry("/Data/gone.txt", False),
        {
            "category": "recycle_bin",
            "artifact_type": "recycle_bin_entry",
            "path": "C:\\Users\\T\\draft.txt",
            "datetime": "2026-04-15T12:00:00.1234567Z",
            "size_bytes": 42,
            "parser": "airlock.recycle",
        },
        {
            "category": "timeline",
            "artifact_type": "fs_time",
            "path": "/Data/live.txt",
            "datetime": "2026-03-02T09:10:00Z",
            "timestamp_desc": "Creation Time",
        },
        {
            "category": "timeline",
            "artifact_type": "fs_time",
            "path": "/Data/live.txt",
            "datetime": "2026-04-10T16:30:00Z",
            "timestamp_desc": "Content Modification Time",
        },
        {
            "category": "timeline",
            "artifact_type": "fs_time",
            "path": "/Data/live.txt",
            "datetime": "2020-01-01T00:00:00Z",
            "timestamp_desc": "Creation Time ($FILE_NAME)",
        },
        {
            "category": "inventory",
            "artifact_type": "ntfs_si_before_fn",
            "derivation": "inferred",
            "path": "/Data/stomp.txt",
        },
        {
            "category": "inventory",
            "artifact_type": "ntfs_si_zero_fraction",
            "derivation": "inferred",
            "path": "/Data/stomp.txt",
        },
        {"category": "carve", "artifact_type": "carved_file", "sha256": "cd" * 32},
        {"category": "carve", "artifact_type": "carved_file", "sha256": "ef" * 32},
        {
            "category": "deletion",
            "artifact_type": "usn_delete_carved",
            "filename": "u-del.txt",
            "datetime": "2026-04-12T10:00:00.1111111Z",
        },
        {
            "category": "xval",
            "artifact_type": "xval_summary",
            "message": "Cross-check of MFT file entries: 3 agree, 0 disagree.",
        },
    ]


def make_run(tmp_path: Path, rows: list[dict[str, Any]], **over: Any) -> Path:
    run = tmp_path / "R-1"
    run.mkdir()
    modules = [
        {"name": n, "status": "ok", "duration_s": 1.0}
        for n in ("inventory", "recycle_bin", "deletion_history", "timeline", "carve")
    ]
    doc = {
        "run_id": "R-1",
        "status": "complete",
        "config": {"preset": "full"},
        "hashes": {"before": {"sha256": IMG_SHA}, "after": {"sha256": IMG_SHA}},
        "integrity": {"ok": True, "problems": []},
        "write_requests_total": 0,
        "findings": {"rows": len(rows)},
        "modules": modules,
        "tool_versions": {"fls": {"version": "sleuthkit 4.12.1"}},
    }
    doc.update(over)
    (run / "run.json").write_text(json.dumps(doc))
    (run / "findings.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    return run


def test_every_class_passes_on_matching_rows(tmp_path: Path) -> None:
    res = scoring.score(truth(), make_run(tmp_path, good_rows()), exit_code=0)
    statuses = {k: v["status"] for k, v in res["classes"].items()}
    assert statuses == {k: "pass" for k in scoring.CLASS_ORDER}, res["classes"]
    assert res["overall"] == "pass"
    assert res["classes"]["live_files"]["expected"] == 4  # live + stomp + $I + $R
    assert res["classes"]["timestamps"]["found"] == 2
    assert res["classes"]["timestomp"]["known_undetected_methods"][0]["method"] == "ntfs3g_xattr"
    assert res["classes"]["carving"]["carved_total"] == 2
    assert res["versions"]["tools"] == {"fls": "sleuthkit 4.12.1"}
    assert res["disagreements"]["summaries"]


def test_a_find_dropped_as_an_inventory_copy_counts_as_carved(tmp_path: Path) -> None:
    """Task 4H.5: the carver found it and dropped it because the run already has that file."""
    rows = [r for r in good_rows() if r.get("sha256") != "cd" * 32]
    run = make_run(tmp_path, rows)
    assert scoring.score(truth(), run, exit_code=0)["classes"]["carving"]["status"] == "fail"
    (run / "modules" / "carve").mkdir(parents=True)
    (run / "modules" / "carve" / "dropped.jsonl").write_text(
        json.dumps({"sha256": "cd" * 32, "source_volume": 0}) + "\nnot json\n"
    )
    got = scoring.score(truth(), run, exit_code=0)["classes"]["carving"]
    assert (got["status"], got["found"], got["already_in_inventory"]) == ("pass", 1, 1)


@pytest.mark.parametrize(
    ("drop", "cls"),
    [
        (lambda r: r.get("path") == "/Data/gone.txt", "deleted_files"),
        (lambda r: r.get("artifact_type") == "recycle_bin_entry", "recycle_bin"),
        (lambda r: r.get("timestamp_desc") == "Creation Time", "timestamps"),
        (lambda r: r.get("artifact_type") == "ntfs_si_zero_fraction", "timestomp"),
        (lambda r: r.get("sha256") == "cd" * 32, "carving"),
        (lambda r: r.get("filename") == "u-del.txt", "usn_carved"),
    ],
)
def test_missing_row_fails_its_class(tmp_path: Path, drop: Any, cls: str) -> None:
    rows = [r for r in good_rows() if not drop(r)]
    res = scoring.score(truth(), make_run(tmp_path, rows))
    assert res["classes"][cls]["status"] == "fail"
    assert res["overall"] == "fail"


def test_false_positives_fail(tmp_path: Path) -> None:
    rows = [
        *good_rows(),
        entry("/Data/live.txt", False),  # a live file reported deleted
        {
            "artifact_type": "ntfs_si_before_fn",
            "derivation": "inferred",
            "path": "/Data/live.txt",
        },
        {"artifact_type": "recycle_bin_entry", "path": "C:\\other.txt", "datetime": None},
        {"artifact_type": "usn_delete_carved", "filename": "u-new.txt", "datetime": None},
    ]
    res = scoring.score(truth(), make_run(tmp_path, rows))
    for cls in ("deleted_files", "timestomp", "recycle_bin", "usn_carved"):
        assert res["classes"][cls]["false_positives"] == 1, cls
        assert res["classes"][cls]["status"] == "fail", cls


def test_wrong_time_and_size_fail_recycle_bin(tmp_path: Path) -> None:
    rows = good_rows()
    for r in rows:
        if r.get("artifact_type") == "recycle_bin_entry":
            r["datetime"] = "2026-04-15T12:00:09Z"
    res = scoring.score(truth(), make_run(tmp_path, rows))
    rb = res["classes"]["recycle_bin"]
    assert rb["found"] == 1 and rb["deletion_time_correct"] == 0
    assert rb["status"] == "fail"


def test_module_states_gate_classes(tmp_path: Path) -> None:
    modules = [
        {"name": "inventory", "status": "skipped", "reason": "needs a ntfs volume; found: exfat"},
        {"name": "recycle_bin", "status": "failed", "reason": "boom"},
        {"name": "carve", "status": "not_available", "reason": "not installed"},
        {"name": "timeline", "status": "ok"},
    ]
    res = scoring.score(truth(), make_run(tmp_path, good_rows(), modules=modules))
    c = res["classes"]
    assert c["live_files"]["status"] == "unsupported"
    assert c["recycle_bin"]["status"] == "fail"
    assert c["carving"]["status"] == "not_run"
    assert c["usn_carved"]["status"] == "not_run"  # deletion_history not in the run
    assert c["timestamps"]["status"] == "pass"


def test_timestamps_fall_back_to_inventory_index(tmp_path: Path) -> None:
    rows = [r for r in good_rows() if r.get("category") != "timeline"]
    modules = [{"name": "inventory", "status": "ok"}]
    run = make_run(tmp_path, rows, modules=modules)
    idx = run / "modules" / "inventory"
    idx.mkdir(parents=True)
    (idx / "files.jsonl").write_text(
        json.dumps(
            {
                "path": "/Data/live.txt",
                "crtime": "2026-03-02T09:10:01Z",
                "mtime": "2026-04-10T16:30:00Z",
            }
        )
        + "\n"
    )
    res = scoring.score(truth(), run)
    ts = res["classes"]["timestamps"]
    assert ts["status"] == "pass" and ts["source"].endswith("files.jsonl")
    assert ts["module"] == "inventory"


def test_integrity_problems_fail_the_set(tmp_path: Path) -> None:
    run = make_run(
        tmp_path,
        good_rows(),
        write_requests_total=3,
        hashes={"before": {"sha256": IMG_SHA}, "after": {"sha256": "00" * 32}},
        integrity={"ok": False, "problems": ["the target's hash changed"]},
    )
    res = scoring.score(truth(), run)
    assert res["overall"] == "fail"
    assert any("write requests" in p for p in res["problems"])
    assert res["run"]["hash_unchanged"] is False


def test_other_image_is_flagged(tmp_path: Path) -> None:
    run = make_run(
        tmp_path,
        good_rows(),
        hashes={"before": {"sha256": "11" * 32}, "after": {"sha256": "11" * 32}},
    )
    res = scoring.score(truth(), run)
    assert res["overall"] == "fail"
    assert "not the one the truth describes" in res["problems"][0]


def test_to_ticks_handles_precisions() -> None:
    a = scoring.to_ticks("2026-04-15T12:00:00.1234567Z")
    b = scoring.to_ticks("2026-04-15T12:00:00Z")
    assert a is not None and b is not None and a - b == 1_234_567
    assert scoring.to_ticks("2026-04-15T12:00:00.123456+00:00") == b + 1_234_560
    assert scoring.to_ticks("yesterday") is None
    assert scoring.close("2026-01-01T00:00:01Z", "2026-01-01T00:00:00.5Z", 1)
    assert not scoring.close("2026-01-01T00:00:03Z", "2026-01-01T00:00:00Z", 2)


def test_cli_score_and_summary(tmp_path: Path) -> None:
    run = make_run(tmp_path, good_rows())
    t = tmp_path / "t.json"
    t.write_text(json.dumps(truth()))
    out = tmp_path / "out"
    rc = scoring.main(
        ["score", "--truth", str(t), "--run", str(run), "--out", str(out / "a" / "score.json")]
    )
    assert rc == 0
    assert scoring.main(["summary", str(out)]) == 0
    summary = json.loads((out / "summary.json").read_text())
    assert summary["overall"] == "ok" and summary["sets"][0]["overall"] == "pass"
    bad = json.loads((out / "a" / "score.json").read_text())
    bad["overall"] = "fail"
    (out / "b").mkdir()
    (out / "b" / "score.json").write_text(json.dumps(bad))
    assert scoring.main(["summary", str(out)]) == 1


def test_cli_reports_a_missing_run(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    t = tmp_path / "t.json"
    t.write_text(json.dumps(truth()))
    rc = scoring.main(
        [
            "score",
            "--truth",
            str(t),
            "--run",
            str(tmp_path / "nope"),
            "--out",
            str(tmp_path / "s.json"),
        ]
    )
    assert rc == 1
    assert "run.json is missing" in capsys.readouterr().err


# -- the carve set's classes (task 4H.9) --------------------------------------------------------

LOST, SPLIT, TWIN, LISTED = "a1" * 32, "b2" * 32, "c3" * 32, "d4" * 32
CASE_LIST = "validation case list"


def carve_truth() -> dict[str, Any]:
    return {
        "schema": 1,
        "set": "carve-unit",
        "kind": "synthetic",
        "fs_type": "ntfs",
        "image_sha256": IMG_SHA,
        "thresholds": {"recall_min": 1.0, "false_positives_max": 0},
        "classes": list(scoring.CARVE_CLASS_MODULE),
        "files": [],
        "carve": [
            {"sha256": LOST, "size": 900, "from": "/P/lost.png", "expect": "carved"},
            {
                "sha256": SPLIT,
                "size": 5000,
                "from": "/P/split.png",
                "expect": "carved",
                "partial": True,
            },
            {"sha256": TWIN, "size": 700, "from": "/A/twin.png", "expect": "dropped"},
        ],
        "features": [
            {"kind": "email", "value": "one@validation.example.org", "where": "unused space"},
            {"kind": "url", "value": "http://validation.example.org/a", "where": "a live file"},
        ],
        "case_hashes": {
            "name": CASE_LIST,
            "matches": [{"path": "/P/kept.png", "sha256": LISTED}],
        },
        "run": {"carve": "staged", "carve_pick": ["images"]},
    }


def carve_rows() -> list[dict[str, Any]]:
    return [
        entry("/P/kept.png", True),
        {
            "category": "case_hash",
            "artifact_type": "case_hash_hit",
            "path": "/P/kept.png",
            "sha256": LISTED,
            "hashset_name": CASE_LIST,
        },
        {"category": "case_hash", "artifact_type": "hashset_status", "hashset_name": CASE_LIST},
        {"category": "carve", "artifact_type": "carved_index_entry", "sha256": LOST},
        {"category": "carve", "artifact_type": "carved_index_entry", "sha256": SPLIT},
        {"category": "carve", "artifact_type": "carve_duplicates_dropped"},
        {"category": "carve", "artifact_type": "bulk_extractor_features", "label": "email"},
        {
            "category": "carve",
            "artifact_type": "feature",
            "label": "email",
            "text": "one@validation.example.org",
        },
        {
            "category": "carve",
            "artifact_type": "feature",
            "label": "url",
            "text": "http://validation.example.org/a",
        },
        {"category": "carve", "artifact_type": "carved_file", "sha256": LOST},
        {"category": "carve", "artifact_type": "carved_file", "sha256": SPLIT},
    ]


def carve_run(
    tmp_path: Path, rows: list[dict[str, Any]] | None = None, **over: Any
) -> tuple[Path, list[dict[str, Any]]]:
    """A run folder as the three stages leave it, and the record of each stage."""
    rows = carve_rows() if rows is None else rows
    mods = [{"name": n, "status": "ok"} for n in ("inventory", "malware")]
    carve = {"name": "carve", "status": "ok", "details": {"level": "index"}}
    doc: dict[str, Any] = {
        "config": {"preset": "full", "carve": "no"},
        "case_hashsets": [{"name": CASE_LIST}],
        "modules": mods,
    }
    run = make_run(tmp_path, rows[:3], **doc)
    stages = [scoring.stage_record(run, "main", 0)]
    idx = run / "modules" / "carve"
    idx.mkdir(parents=True)
    index = [
        {"sha256": LOST, "size_bytes": 900, "partial": False, "sector_ranges": [[8, 9]]},
        {
            "sha256": SPLIT,
            "size_bytes": 5000,
            "partial": True,
            "sector_ranges": [[16, 19], [32, 37]],
        },
    ]
    (idx / "carve-index.jsonl").write_text("".join(json.dumps(e) + "\n" for e in index))
    (idx / "dropped.jsonl").write_text(json.dumps({"sha256": TWIN}) + "\n")
    (idx / "carved" / "v0").mkdir(parents=True)
    (idx / "carved" / "v0" / "photorec.log").write_text("the carver's own log\n")
    follow = {"kind": "carve", "status": "ok", "target_check": {"method": "serial_size_sample"}}
    doc["modules"] = [*mods, carve]
    doc["followups"] = [{**follow, "number": 1, "write_requests": {"write_requests": 0}}]
    doc.update(over)
    _rewrite(run, rows[:9], doc)
    stages.append(scoring.stage_record(run, "carve-index", 0))
    kept = idx / "carved" / "v0" / "chosen"
    kept.mkdir()
    (kept / "c-1.png").write_bytes(b"png")
    doc["followups"] = [*doc["followups"], {**follow, "number": 2}]
    _rewrite(run, rows, doc)
    stages.append(scoring.stage_record(run, "carve-keep", 0))
    stages.append(scoring.stage_record(run, "verify", 0))
    return run, stages


def _rewrite(run: Path, rows: list[dict[str, Any]], over: dict[str, Any]) -> None:
    doc = json.loads((run / "run.json").read_text())
    doc.update(over)
    (run / "run.json").write_text(json.dumps(doc))
    (run / "findings.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))


def _carve_status(run: Path, stages: list[dict[str, Any]] | None, **truth_over: Any) -> Any:
    t = {**carve_truth(), **truth_over}
    return scoring.score(t, run, exit_code=0, stages=stages)["classes"]


def test_carve_set_classes_pass_on_a_staged_run(tmp_path: Path) -> None:
    run, stages = carve_run(tmp_path)
    assert [s["carve_module"] for s in stages] == [None, "ok", "ok", "ok"]
    assert [s["carved_files"] for s in stages] == [0, 0, 1, 1]
    res = scoring.score(carve_truth(), run, exit_code=0, stages=stages)
    statuses = {k: v["status"] for k, v in res["classes"].items()}
    assert statuses == {k: "pass" for k in scoring.CARVE_CLASS_MODULE}, res["classes"]
    assert res["overall"] == "pass"
    assert [s["name"] for s in res["stages"]] == ["main", "carve-index", "carve-keep", "verify"]


def test_carve_set_without_stages_is_not_scored_as_passed(tmp_path: Path) -> None:
    run, _stages = carve_run(tmp_path)
    classes = _carve_status(run, None)
    for cls in ("carve_opt_in", "carve_index", "carve_followup"):
        assert classes[cls]["status"] == "not_run", cls
    assert classes["case_hashes"]["status"] == "pass"


def test_carving_that_was_not_asked_for_fails(tmp_path: Path) -> None:
    run, stages = carve_run(tmp_path)
    stages[0] = {**stages[0], "carve_module": "ok", "carve_rows": 4}
    res = _carve_status(run, stages)["carve_opt_in"]
    assert res["status"] == "fail"
    assert any("carve rows" in m for m in res["missing"])


def test_bytes_left_by_the_index_level_fail(tmp_path: Path) -> None:
    run, stages = carve_run(tmp_path)
    stages[1] = {**stages[1], "carved_files": 2}
    assert _carve_status(run, stages)["carve_index"]["status"] == "fail"
    stages[1] = {**stages[1], "carved_files": 0, "exit_code": 1}
    assert _carve_status(run, stages)["carve_index"]["status"] == "fail"


def test_a_find_missing_from_the_index_or_of_another_size_fails(tmp_path: Path) -> None:
    run, stages = carve_run(tmp_path)
    idx = run / "modules" / "carve" / "carve-index.jsonl"
    lines = idx.read_text().splitlines()
    idx.write_text(lines[1] + "\n")
    classes = _carve_status(run, stages)
    assert classes["carve_index"]["status"] == "fail"
    assert classes["carve_index"]["missing"] == [f"/P/lost.png ({LOST[:12]})"]
    idx.write_text(lines[0].replace("900", "901") + "\n" + lines[1] + "\n")
    assert _carve_status(run, stages)["carve_index"]["status"] == "fail"


def test_partial_marks_are_checked_both_ways(tmp_path: Path) -> None:
    run, stages = carve_run(tmp_path)
    idx = run / "modules" / "carve" / "carve-index.jsonl"
    whole = idx.read_text()
    idx.write_text(whole.replace('"partial": true', '"partial": false'))
    res = _carve_status(run, stages)["carve_partial"]
    assert (res["status"], res["found"]) == ("fail", 1)
    idx.write_text(whole.replace('"partial": false', '"partial": true'))
    res = _carve_status(run, stages)["carve_partial"]
    assert (res["status"], res["false_positives"]) == ("fail", 1)


def test_a_copy_that_was_kept_fails_duplicates(tmp_path: Path) -> None:
    rows = [*carve_rows(), {"category": "carve", "artifact_type": "carved_file", "sha256": TWIN}]
    run, stages = carve_run(tmp_path, rows)
    assert _carve_status(run, stages)["carve_duplicates"]["status"] == "fail"
    (run / "modules" / "carve" / "dropped.jsonl").write_text("")
    res = _carve_status(run, stages)["carve_duplicates"]
    assert res["missing"] == [f"/A/twin.png ({TWIN[:12]})"]


def test_followup_problems_fail(tmp_path: Path) -> None:
    run, stages = carve_run(tmp_path)
    assert _carve_status(run, stages)["carve_followup"]["status"] == "pass"
    # The run no longer verifies.
    bad = [*stages[:3], {**stages[3], "exit_code": 1}]
    res = _carve_status(run, bad)["carve_followup"]
    assert res["status"] == "fail" and "does not verify" in res["missing"][0]
    # An earlier row was rewritten by a follow-up.
    f = run / "findings.jsonl"
    f.write_text(f.read_text().replace("/P/kept.png", "/P/KEPT.png", 1))
    res = _carve_status(run, stages)["carve_followup"]
    assert any("changed afterwards" in m for m in res["missing"])


def test_a_failed_followup_or_a_write_request_fails(tmp_path: Path) -> None:
    run, stages = carve_run(tmp_path)
    doc = json.loads((run / "run.json").read_text())
    doc["followups"][1]["status"] = "failed"
    doc["followups"][0]["write_requests"] = {"write_requests": 3}
    (run / "run.json").write_text(json.dumps(doc))
    res = _carve_status(run, stages)["carve_followup"]
    assert res["status"] == "fail"
    assert any("ended failed" in m for m in res["missing"])
    assert any("write requests" in m for m in res["missing"])


def test_features_need_every_planted_value_and_bulk_extractor(tmp_path: Path) -> None:
    rows = [r for r in carve_rows() if r.get("label") != "url"]
    run, stages = carve_run(tmp_path, rows)
    res = _carve_status(run, stages)["features"]
    assert res["status"] == "fail"
    assert res["missing"] == ["url http://validation.example.org/a (a live file)"]
    none = [r for r in carve_rows() if r["artifact_type"] != "bulk_extractor_features"]
    (run / "findings.jsonl").write_text("".join(json.dumps(r) + "\n" for r in none))
    assert _carve_status(run, None)["features"]["status"] == "not_run"


def test_case_hash_hits_on_other_files_or_under_another_list_fail(tmp_path: Path) -> None:
    extra = {
        "category": "case_hash",
        "artifact_type": "case_hash_hit",
        "path": "/P/other.png",
        "sha256": "ee" * 32,
        "hashset_name": CASE_LIST,
    }
    run, stages = carve_run(tmp_path, [*carve_rows(), extra])
    res = _carve_status(run, stages)["case_hashes"]
    assert (res["status"], res["false_positives"]) == ("fail", 1)
    rows = [r for r in carve_rows() if r["artifact_type"] != "case_hash_hit"]
    (run / "findings.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    res = _carve_status(run, None)["case_hashes"]
    assert (res["status"], res["found"]) == ("fail", 0)


def test_case_hash_list_must_be_recorded_in_the_run(tmp_path: Path) -> None:
    run, stages = carve_run(tmp_path, case_hashsets=[])
    assert _carve_status(run, stages)["case_hashes"]["status"] == "fail"


def test_cli_stage_records_and_replaces(tmp_path: Path) -> None:
    run, _stages = carve_run(tmp_path)
    out = tmp_path / "stages.json"
    for code in ("3", "0"):
        args = ["stage", "--run", str(run), "--name", "main", "--out", str(out)]
        assert scoring.main([*args, "--exit-code", code]) == 0
    doc = json.loads(out.read_text())
    assert [(s["name"], s["exit_code"]) for s in doc["stages"]] == [("main", 0)]
    t = tmp_path / "truth.json"
    t.write_text(json.dumps(carve_truth()))
    score = tmp_path / "score.json"
    rc = scoring.main(
        ["score", "--truth", str(t), "--run", str(run), "--out", str(score), "--stages", str(out)]
    )
    assert rc == 0
    assert json.loads(score.read_text())["stages"][0]["name"] == "main"
