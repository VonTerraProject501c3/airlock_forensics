"""Time and space per step (task 4I.11).

In the 2026-11-29 review the wizard gave one rough figure from the drive's size, which overstated
the record steps and said nothing per step. The estimate is now per step, with the closing hash
on its own line, and the content steps come from file counts: an earlier run of the same drive,
or this run's own file list once it is done.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from forensic_analyze import estimate, inventory_index

TB = estimate.TB


def _index(run: Path, files: dict[str, int]) -> None:
    entries = [
        {"volume_index": 0, "inode": f"{n}-128-1", "path": p, "size_bytes": size,
         "allocated": True, "deleted": False, "mtime": None, "atime": None, "ctime": None,
         "crtime": None, "inode_ref": f"v0:{n}-1"}
        for n, (p, size) in enumerate(sorted(files.items()), start=100)
    ]  # fmt: skip
    inventory_index.write_index(inventory_index.index_path(run), entries)


FILES = {
    "/a.jpg": 4_000_000,
    "/b.PNG": 1_000_000,
    "/c.mp4": 500_000_000,
    "/d.pdf": 2_000_000,
    "/e.mp3": 5_000_000,
    "/f.txt.bak": 10,
    "/g.bin": 0,
}


def test_counts_by_kind_of_file(tmp_path: Path) -> None:
    _index(tmp_path, FILES)
    c = estimate.counts_from_index(tmp_path)
    assert c is not None and c.source == "this run"
    assert (c.entries, c.files) == (7, 6)  # the empty file is listed, not counted
    assert c.families["images"] == (2, 5_000_000)
    assert c.families["video"] == (1, 500_000_000)
    assert c.families["documents"] == (1, 2_000_000)
    assert c.families["audio"] == (1, 5_000_000)
    assert estimate.counts_from_index(tmp_path / "none") is None


def test_before_the_file_list_content_steps_wait(tmp_path: Path) -> None:
    lines = estimate.plan(["inventory", "users", "images", "timeline"], 5 * TB, None, "gpu")
    by = {ln.step: ln for ln in lines}
    assert by["inventory"].minutes is not None and by["inventory"].minutes < 30  # minutes, not h
    assert by["images"].minutes is None and by["timeline"].minutes is None
    assert lines[-1].step == "closing hash"
    assert 500 < lines[-1].minutes < 600  # 5 TB at 150 MB/s: about 9 hours
    text = estimate.render(lines, {"images": "Images"}, None)
    assert "plus 2 step(s) estimated after the file list" in text
    assert "once the file list is done" in text and "not promises" in text


def test_content_steps_from_counts_and_where_the_ai_runs(tmp_path: Path) -> None:
    _index(tmp_path, FILES)
    c = estimate.counts_from_index(tmp_path)
    gpu = {ln.step: ln for ln in estimate.plan(["images", "video", "malware"], TB, c, "gpu")}
    cpu = {ln.step: ln for ln in estimate.plan(["images", "video", "malware"], TB, c, "cpu")}
    assert gpu["images"].minutes < cpu["images"].minutes
    assert gpu["images"].write_bytes == 5_000_000  # the pictures are copied
    assert "2 pictures" in gpu["images"].basis and "AI on gpu" in gpu["images"].basis
    assert gpu["malware"].write_bytes == 0 and "reads 6 files" in gpu["malware"].basis
    passes = estimate.plan([], TB, c, "gpu", hash_passes=2)
    assert passes[-1].minutes == 2 * estimate.plan([], TB, c, "gpu")[-1].minutes


def test_the_picture_step_counts_a_sample_of_descriptions(tmp_path: Path) -> None:
    """Task 4M.7: every picture is screened; only the sample is described in the run."""
    _index(tmp_path, {f"/p{n}.jpg": 1_000_000 for n in range(3000)})
    c = estimate.counts_from_index(tmp_path)
    every = estimate.plan(["images"], TB, c, "gpu")[0]
    some = estimate.plan(["images"], TB, c, "gpu", sample=1000)[0]
    assert every.minutes - some.minutes == pytest.approx(
        2000 * estimate.DESCRIBE_SECONDS["gpu"] / 60
    )
    assert "about 1,000 described now and the rest on request" in some.basis
    assert "on request" not in every.basis
    few = estimate.plan(["images"], TB, c, "gpu", sample=5000)[0]  # fewer than the sample
    assert few.minutes == every.minutes and "on request" not in few.basis
    assert estimate.describe_sample("all") is None and estimate.describe_sample("sample") == 1000
    # A follow-up: about 4 seconds a picture on a GPU, so 1,000 take a bit over an hour.
    assert 60 < estimate.describe_minutes(1000, "gpu") < 80
    assert estimate.describe_minutes(1000, "cpu") > 10 * estimate.describe_minutes(1000, "gpu")


def test_an_earlier_run_of_the_same_drive_gives_the_counts(tmp_path: Path) -> None:
    out = tmp_path / "out"
    for name, serial, size in (("R-1", "S-1", TB), ("R-2", "OTHER", TB), ("R-3", "S-1", 2 * TB)):
        run = out / "cases" / "C" / name
        run.mkdir(parents=True)
        (run / "run.json").write_text(
            json.dumps({"target": {"serial": serial, "size_bytes": size}}), encoding="utf-8"
        )
        _index(run, FILES if name == "R-1" else {"/x.jpg": 1})
    c = estimate.earlier_counts(out, "S-1", TB)
    assert c is not None and c.source == "the file list of run R-1" and c.files == 6
    assert estimate.earlier_counts(out, "S-9", TB) is None
    assert estimate.earlier_counts(out, "", TB) is None


def test_where_the_ai_runs() -> None:
    assert estimate.ai_device(None) == "cpu"
    assert estimate.ai_device({"fallback": "off"}) == "off"
    gpu = {"placement": {"model_buffers_mib": {"Vulkan1": 4400.0, "CPU": 300.0}}}
    assert estimate.ai_device(gpu) == "gpu"
    assert estimate.ai_device({"placement": {"model_buffers_mib": {"CPU": 4400.0}}}) == "cpu"
    # Task 4M.5: before the model server has started, the tier chosen at boot decides.
    assert estimate.ai_device(None, {"n_gpu_layers": 99, "backend": "vulkan"}) == "gpu"
    assert estimate.ai_device(None, {"n_gpu_layers": 0, "backend": "cpu"}) == "cpu"
    assert estimate.ai_device(None, {"n_gpu_layers": "many"}) == "cpu"
    assert estimate.ai_device({"fallback": "off"}, {"n_gpu_layers": 99}) == "off"  # as reported


def test_the_estimate_uses_the_boot_time_choice_until_the_server_has_started(
    airlock_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from airlock_ai import config as cfgmod  # noqa: PLC0415
    from airlock_ai import llm  # noqa: PLC0415
    from airlock_common import jsonio  # noqa: PLC0415

    monkeypatch.setenv(llm.RUN_DIR_ENV, str(airlock_env / "no-server-yet"))
    assert estimate.session_device() == "cpu"  # no probe result either
    state = cfgmod.tier_state_path()
    state.parent.mkdir(parents=True, exist_ok=True)
    jsonio.dump_json(state, {"schema": 1, "tier": "tier2", "n_gpu_layers": 99})
    assert estimate.session_device() == "gpu"


def test_the_record_for_run_json(tmp_path: Path) -> None:
    _index(tmp_path, FILES)
    c = estimate.counts_from_index(tmp_path)
    rec = estimate.as_record(estimate.plan(["images"], TB, c, "gpu"), c, "gpu")
    assert rec["device"] == "gpu" and rec["counts"]["families"]["images"] == [2, 5_000_000]
    assert [s["step"] for s in rec["steps"]] == ["images", "closing hash"]
    lines = [estimate.Line(**x) for x in rec["steps"]]
    assert "Total:" in estimate.render(lines, {}, c)
