"""The case record (task 4K.1): what a case holds, rebuilt from its signed runs.

On 2026-12-02 review asked that a case build up over runs (one run does the Recycle Bin, the next
the pictures). ``case.json`` says, per drive, which steps are done and in which run, and which
run's full hash is the anchor later runs check the drive against.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from forensic_analyze import caserecord, signing

DRIVE = {"kind": "device", "model": "MODEL 5TB", "serial": "SER-1", "size_bytes": 5_000_947_302_400,
         "sample": {"sha256": "c" * 64, "bytes_each_end": 1048576}, "path": "/dev/sdz"}  # fmt: skip


def _module(name: str, status: str = "ok", findings: int = 10) -> dict[str, Any]:
    return {"name": name, "title": name.title(), "status": status, "findings": findings,
            "duration_s": 1.0, "reason": "" if status == "ok" else "why"}  # fmt: skip


def _run(case: Path, run_id: str, modules: list[dict[str, Any]], *, sign: bool = True,
         target: dict[str, Any] | None = None, **doc: Any) -> Path:  # fmt: skip
    run = case / run_id
    run.mkdir(parents=True)
    base = {
        "run_id": run_id,
        "status": "complete",
        "finished_utc": f"{run_id[2:6]}-{run_id[6:8]}-{run_id[8:10]}T{run_id[11:13]}:00:00Z",
        "target": DRIVE if target is None else target,
        "hashes": {"passes": 1, "after": {"sha256": "a" * 64, "md5": "b" * 32, "complete": True,
                                          "finished_utc": "2026-12-02T01:27:06Z",
                                          "duration_s": 32760.0}},
        "modules": modules,
    }  # fmt: skip
    base.update(doc)
    (run / "run.json").write_text(json.dumps(base), encoding="utf-8")
    if sign:
        signing.hash_and_sign(run, case.parents[1])
    return run


@pytest.fixture
def case(tmp_path: Path, airlock_env: Path) -> Path:
    del airlock_env
    if shutil.which("openssl") is None:
        pytest.skip("needs openssl")
    d = tmp_path / "out" / "cases" / "CASE-1"
    d.mkdir(parents=True)
    return d


def test_steps_build_up_over_runs_and_the_first_full_hash_is_the_anchor(case: Path) -> None:
    _run(case, "R-20261201T120000Z-500001", [_module("inventory"), _module("recycle_bin")])
    _run(case, "R-20261203T090000Z-a1b2c3", [_module("images", findings=500)],
         hashes={"method": "anchor", "anchor": "R-20261201T120000Z-500001"})  # fmt: skip
    _run(case, "R-20261204T090000Z-d4e5f6", [_module("recycle_bin", findings=12)],
         hashes={"passes": 1, "after": {"sha256": "e" * 64, "complete": True}})  # fmt: skip
    rec = json.loads(caserecord.write(case).read_text(encoding="utf-8"))
    (drive,) = rec["drives"]
    assert drive["key"] == "device:SER-1:5000947302400"
    assert drive["identity"]["sample"]["sha256"] == "c" * 64 and "path" not in drive["identity"]
    assert drive["anchor"] == {"run_id": "R-20261201T120000Z-500001", "which": "after",
                               "sha256": "a" * 64, "md5": "b" * 32,
                               "finished_utc": "2026-12-02T01:27:06Z",
                               "duration_s": 32760.0}  # fmt: skip
    assert drive["done"] == ["images", "inventory", "recycle_bin"]
    assert drive["steps"]["recycle_bin"]["run_id"] == "R-20261204T090000Z-d4e5f6"  # the latest
    assert drive["steps"]["recycle_bin"]["findings"] == 12
    assert drive["steps"]["images"]["run_id"] == "R-20261203T090000Z-a1b2c3"
    checks = {r["run_id"]: r["drive_check"] for r in rec["runs"]}
    assert checks == {"R-20261201T120000Z-500001": "full_hash",
                      "R-20261203T090000Z-a1b2c3": "anchor",
                      "R-20261204T090000Z-d4e5f6": "full_hash"}  # fmt: skip


def test_a_run_that_does_not_verify_or_did_not_finish_is_not_used(case: Path) -> None:
    good = _run(case, "R-20261201T120000Z-500001", [_module("inventory")])
    bad = _run(case, "R-20261202T120000Z-111111", [_module("images")])
    doc = json.loads((bad / "run.json").read_text(encoding="utf-8"))
    doc["modules"][0]["findings"] = 99999  # changed after signing
    (bad / "run.json").write_text(json.dumps(doc), encoding="utf-8")
    _run(case, "R-20261203T120000Z-222222", [_module("users")], sign=False, status="stopped")
    _run(case, "R-20261204T120000Z-333333", [_module("audio")], sign=False)
    rec = caserecord.build(case)
    used = {r["run_id"]: r for r in rec["runs"]}
    assert used[good.name]["used"] is True
    assert used[bad.name]["not_used"] == "signature: changed: run.json"
    assert used["R-20261203T120000Z-222222"]["not_used"] == "status 'stopped', not complete"
    assert used["R-20261204T120000Z-333333"]["not_used"].startswith("signature: ")
    (drive,) = rec["drives"]
    assert drive["done"] == ["inventory"]  # nothing from a run that is not used


def test_each_drive_of_a_case_has_its_own_steps_and_anchor(case: Path) -> None:
    _run(case, "R-20261201T120000Z-500001", [_module("inventory")])
    other = {**DRIVE, "serial": "SER-2", "size_bytes": 1000, "sample": {}}
    _run(case, "R-20261202T120000Z-500002", [_module("users", "failed")], target=other,
         hashes={"passes": 1, "after": {"sha256": "", "error": "read error"}})  # fmt: skip
    rec = caserecord.build(case)
    by_key = {d["key"]: d for d in rec["drives"]}
    assert set(by_key) == {"device:SER-1:5000947302400", "device:SER-2:1000"}
    second = by_key["device:SER-2:1000"]
    assert second["anchor"] is None  # its hash failed: no anchor, the next run hashes it
    assert second["done"] == [] and second["steps"]["users"]["status"] == "failed"
    assert caserecord.drive_of(rec, other) is second
    assert caserecord.drive_of(rec, {**DRIVE, "serial": "SER-3"}) is None


def test_an_empty_or_missing_case_has_nothing(tmp_path: Path) -> None:
    assert caserecord.build(tmp_path / "none") == {
        "schema": 1, "case_id": "none", "runs": [], "drives": []}  # fmt: skip


def test_what_a_new_run_is_offered(case: Path) -> None:
    """Task 4K.2: the wizard asks the case record which steps are done on the drive."""
    _run(case, "R-20261201T120000Z-500001", [_module("inventory", findings=4800000),
                                             _module("users", "skipped", 0)])  # fmt: skip
    drive = caserecord.for_target(case.parents[1], "CASE-1", DRIVE)
    assert drive is not None and drive["runs"] == ["R-20261201T120000Z-500001"]
    assert caserecord.done_steps(drive) == {
        "inventory": "done in R-20261201T120000Z-500001 (2026-12-01, 4,800,000 rows)"}  # fmt: skip
    assert caserecord.for_target(case.parents[1], "OTHER", DRIVE) is None
    assert caserecord.done_steps(None) == {}


def test_the_case_page_shows_every_step_with_its_run(case: Path) -> None:
    """Task 4K.5: one page for the case, rebuilt from its runs, each step linked to its run."""
    from forensic_analyze import casepage, homepage  # noqa: PLC0415

    first = _run(case, "R-20261201T120000Z-500001", [_module("inventory", findings=4800000),
                                                     _module("recycle_bin")])  # fmt: skip
    homepage.build(first)
    _run(case, "R-20261203T090000Z-a1b2c3", [_module("images", findings=500)],
         hashes={"method": "anchor", "anchor": {"run_id": first.name}})  # fmt: skip
    _run(case, "R-20261204T090000Z-d4e5f6", [_module("<b>x</b>")], sign=False)
    out = casepage.build(case)
    assert out == case.parents[1] / "review" / "CASE-1" / "index.html"
    page = out.read_text(encoding="utf-8")
    assert "<h2>MODEL 5TB SER-1, 5.00 TB</h2>" in page
    assert ("Anchor: hashed in full in run <a href=\"R-20261201T120000Z-500001/index.html\">"
            "R-20261201T120000Z-500001</a> (2026-12-02, about 9.1 h)") in page  # fmt: skip
    assert "<td>Inventory</td><td>ok</td><td class=n>4,800,000</td>" in page
    assert "<td>Images</td><td>ok</td><td class=n>500</td><td>R-20261203T090000Z-a1b2c3" in page
    assert "R-20261203T090000Z-a1b2c3: complete, used; drive checked against the anchor" in page
    assert "R-20261204T090000Z-d4e5f6: complete, not used: signature: " in page
    assert "<b>x</b>" not in page  # escaped, and from a run that is not used
    assert 'href="../index.html"' in homepage.build(first).read_text(encoding="utf-8")
