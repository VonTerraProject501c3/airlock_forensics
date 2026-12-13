"""Carve levels ``index`` and ``chosen`` (task 4H.6): every find is hashed and deleted while
the carver runs, within a fixed scratch budget; a chosen find is written out again from its
recorded sectors and kept only when its SHA-256 matches."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
from pathlib import Path
from typing import Any

import pytest
from test_module_carve import (
    GONE,
    LIVE,
    MIB,
    STUB_PHOTOREC,
    TWIN,
    _screening,
    sha,
    triage_batch,
)
from test_parsers_ntfs_fixture import make_ctx, stub_tool

from airlock_common import proc
from forensic_analyze import carveplan, extract, presets
from forensic_analyze import sandbox as sb
from forensic_analyze.api import Volume
from forensic_analyze.inventory_index import iter_files
from forensic_analyze.modules import carve

KIB = 1024
needs_photorec = pytest.mark.skipif(not shutil.which("photorec"), reason="needs photorec")


def bmp_bytes(width: int = 400, height: int = 300) -> bytes:
    """A plain 24-bit picture of one colour with a few stripes (neutral content)."""
    row = bytes((60, 120, 180)) * width
    stripe = bytes((180, 120, 60)) * width
    body = b"".join(stripe if y % 50 == 0 else row for y in range(height))
    header = struct.pack("<2sIHHI", b"BM", 54 + len(body), 0, 0, 54)
    info = struct.pack("<IiiHHIIiiII", 40, width, height, 1, 24, 0, len(body), 2835, 2835, 0, 0)
    return header + info + body


BIG = bmp_bytes()


def with_limits(ctx: Any) -> Any:
    """Give ``ctx`` a tool runner that applies the size limit and the watcher, as a run does."""
    box = sb.Sandbox(method="none")

    def tool(argv: list[str], **kw: Any) -> Any:
        kw.pop("devices", None)
        try:
            cp, _rec = box.run([str(a) for a in argv], workdir=ctx.workdir, **kw)
        except (sb.LimitExceeded, FileNotFoundError) as exc:  # as the run's recorder answers
            raise proc.ToolError(str(exc)) from exc
        return cp

    ctx.tool = tool
    return ctx


@pytest.fixture
def plain(tmp_path: Path) -> Path:
    """A volume with no file system the carver knows: three pictures and a large one."""
    img = tmp_path / "plain.img"
    blob = bytearray(8 * MIB)
    for at, data in ((1, LIVE), (2, GONE), (3, TWIN), (4, BIG)):
        blob[at * MIB : at * MIB + len(data)] = data
    img.write_bytes(bytes(blob))
    return img


def _run(
    img: Path, run: Path, level: str, picks: tuple[str, ...] = (), fs: str = "xfs"
) -> tuple[Any, list[dict[str, Any]]]:
    options = {"preset": "standard", "carve": level, "carve_pick": list(picks)}
    volumes = (Volume(0, 0, img.stat().st_size, fs),)
    ctx, rows = make_ctx(img, run, "carve", options=options, volumes=volumes)
    return with_limits(ctx), rows


def _entries(run: Path) -> dict[str, dict[str, Any]]:
    text = (run / "modules" / "carve" / carve.INDEX_NAME).read_text()
    assert text == "" or text.endswith("\n")
    return {e["sha256"]: e for e in map(json.loads, text.splitlines())}


def _left(run: Path) -> set[str]:
    """SHA-256 of every file the carver's folder still holds."""
    folder = run / "modules" / "carve" / "carved"
    return {sha(p.read_bytes()) for p in folder.rglob("*") if p.is_file() and p.suffix != ".log"}


@needs_photorec
def test_index_lists_every_find_and_keeps_none(
    plain: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = tmp_path / "run"
    _screening(monkeypatch)
    # The carver may write 64 KiB per find: the large picture is cut, and hashed from the source.
    monkeypatch.setattr(carve, "INDEX_FILE_CAP", 64 * KIB)
    assert len(BIG) > 5 * 64 * KIB
    before = sha(plain.read_bytes())
    triage_batch(run, [("/live.png", LIVE)])
    ctx, rows = _run(plain, run, "index")
    res = carve.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert sha(plain.read_bytes()) == before

    entries = _entries(run)
    assert set(entries) == {sha(GONE), sha(TWIN), sha(BIG)}  # LIVE: dropped, the run lists it
    gone = entries[sha(GONE)]
    assert gone["id"] == "v0-4096" and gone["sector_ranges"][0][0] == 2 * MIB // 512
    assert (gone["type"], gone["family"], gone["size_bytes"]) == ("png", "images", len(GONE))
    assert gone["offset_bytes"] == 2 * MIB and gone["sector_size"] == 512
    assert gone["md5"] == hashlib.md5(GONE, usedforsecurity=False).hexdigest()
    assert gone["kept"] is False and gone["over_size_limit"] is False
    assert gone["hashed_from"] == "carved_file" and gone["carve_method"] == "in_place"
    big = entries[sha(BIG)]
    assert big["over_size_limit"] is True and big["hashed_from"] == "source"
    assert (big["type"], big["size_bytes"]) == ("bmp", len(BIG))

    # Nothing found is left on the output drive, and nothing is listed as a carved file.
    assert _left(run) & {sha(GONE), sha(TWIN), sha(BIG), sha(LIVE)} == set()
    assert not list((run / "modules" / "carve" / "carved").rglob("*.png"))
    assert not list((run / "modules" / "carve" / "carved").rglob("*.bmp"))
    assert not [c for c in iter_files(run, include_carved=True) if c["volume_index"] == -1]
    assert not [r for r in rows if r["artifact_type"] in {"carved_file", "screen_nudity"}]

    listed = {r["sha256"]: r for r in rows if r["artifact_type"] == "carved_index_entry"}
    assert set(listed) == set(entries)
    assert "listed as v0-4096 and not kept" in listed[sha(GONE)]["message"]
    assert listed[sha(GONE)]["source_record"] == "modules/carve/carve-index.jsonl#id=v0-4096"
    assert "hashes were taken from its sectors" in listed[sha(BIG)]["message"]
    assert res.counts["indexed_images"] == 3 and res.counts["dropped_in_inventory"] == 1
    assert res.details["level"] == "index"
    assert res.details["index"] == {
        "entries": 3,
        "file": "modules/carve/carve-index.jsonl",
        "file_limit_bytes": 64 * KIB,
        "scratch_budget_bytes": presets.CARVE_INDEX_SCRATCH_BYTES,
    }
    (vol,) = res.details["volumes"]
    assert vol["scope"] == "whole_volume" and 0 < vol["scratch_peak_bytes"] < len(
        plain.read_bytes()
    )


@needs_photorec
def test_chosen_keeps_only_the_picked_kinds_checked_against_their_hash(
    plain: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = tmp_path / "run"
    _screening(monkeypatch)
    monkeypatch.setattr(carve, "INDEX_FILE_CAP", 64 * KIB)
    ctx, rows = _run(plain, run, "chosen", ("images",))
    res = carve.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    entries = _entries(run)
    assert set(entries) == {sha(LIVE), sha(GONE), sha(TWIN), sha(BIG)}
    assert all(e["kept"] for e in entries.values())
    kept = {r["sha256"]: r for r in rows if r["artifact_type"] == "carved_file"}
    assert set(kept) == set(entries)
    # Written out from the recorded sectors, the large one whole, under the entry's id.
    path = run / "modules" / "carve" / "carved" / "v0" / "chosen" / f"{entries[sha(BIG)]['id']}.bmp"
    assert kept[sha(BIG)]["path"] == "/" + path.relative_to(run).as_posix()
    assert path.read_bytes() == BIG
    lines = {
        c["sha256"]: c for c in iter_files(run, include_carved=True) if c["volume_index"] == -1
    }
    assert set(lines) == set(entries)
    assert lines[sha(GONE)]["carve_id"] == entries[sha(GONE)]["id"]
    listed = {r["sha256"]: r for r in rows if r["artifact_type"] == "carved_index_entry"}
    assert "It was chosen" in listed[sha(GONE)]["message"]
    assert res.counts["chosen_kept"] == 4 and res.details["picked"] == ["images"]
    # Kept finds are screened like any carved file.
    assert {r["sha256"] for r in rows if r["artifact_type"] == "screen_nudity"} >= {sha(GONE)}
    # PhotoRec's own copies are gone: only the chosen folder holds files.
    folder = run / "modules" / "carve" / "carved" / "v0"
    assert {p.parent.name for p in folder.rglob("*") if p.suffix in {".png", ".bmp"}} == {"chosen"}


@needs_photorec
def test_chosen_keeps_nothing_of_a_kind_that_was_not_picked(
    plain: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = tmp_path / "run"
    _screening(monkeypatch)
    ctx, rows = _run(plain, run, "chosen", ("documents",))
    res = carve.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert len(_entries(run)) == 4 and not any(e["kept"] for e in _entries(run).values())
    assert not [r for r in rows if r["artifact_type"] == "carved_file"]
    assert not (run / "modules" / "carve" / "carved" / "v0" / "chosen").exists()


def _stub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, body: str) -> Path:
    bin_dir = tmp_path / "bin"
    stub_tool(bin_dir, "photorec", body)
    (bin_dir / "pictures").mkdir()
    (bin_dir / "pictures" / "a.png").write_bytes(GONE)
    (bin_dir / "pictures" / "b.png").write_bytes(TWIN)
    monkeypatch.setenv("PATH", f"{bin_dir}:{os.environ['PATH']}")
    monkeypatch.setattr(carveplan, "method", lambda _e, _v: (carveplan.IN_PLACE, "test"))
    monkeypatch.setattr(
        carve.shutil, "which", lambda name: str(bin_dir / name) if name == "photorec" else None
    )
    if os.geteuid() == 0:
        monkeypatch.setattr(extract.os, "geteuid", lambda: 1000)
    img = tmp_path / "v.img"
    blob = bytearray(MIB)
    blob[100 * 512 : 100 * 512 + len(GONE)] = GONE
    img.write_bytes(bytes(blob))
    return img


# Writes a find and its report entry, then waits for the find to be taken away before it
# writes the next: it ends with exit 3 if nothing takes its finds while it runs.
STUB_WAITS = r"""
import pathlib, sys, time
a = sys.argv[1:]
log = pathlib.Path(a[a.index("/logname") + 1])
out = pathlib.Path(a[a.index("/d") + 1] + ".1")
src = pathlib.Path(__file__).with_name("pictures")
out.mkdir(parents=True)
report = open(out / "report.xml", "w")
report.write("<dfxml><source><sectorsize>512</sectorsize></source>\n")
for name, pic, sector in (("f0000100.png", "a.png", 100), ("f0000900.png", "b.png", 900)):
    data = (src / pic).read_bytes()
    (out / name).write_bytes(data)
    report.write(
        f"<fileobject><filename>{name}</filename><filesize>{len(data)}</filesize><byte_runs>"
        f"<byte_run offset='0' img_offset='{sector * 512}' len='4096'/></byte_runs></fileobject>\n"
    )
    report.flush()
    end = time.monotonic() + 20
    while (out / name).exists():
        if time.monotonic() > end:
            sys.exit(3)
        time.sleep(0.05)
report.write("</dfxml>\n")
log.write_text("Disk x - 1 MB (RO), sector size=512\nPhotoRec exited normally.\n")
"""


def test_finds_are_hashed_and_deleted_while_the_carver_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    img = _stub(tmp_path, monkeypatch, STUB_WAITS)
    run = tmp_path / "run"
    ctx, rows = _run(img, run, "index")
    res = carve.MODULE.run(ctx)
    assert res.status == "ok", [(r["artifact_type"], r.get("text")) for r in rows]
    entries = _entries(run)
    assert set(entries) == {sha(GONE), sha(TWIN)}
    assert entries[sha(GONE)]["sector_ranges"] == [[100, 107]]
    assert entries[sha(TWIN)]["id"] == "v0-900"
    # The stub ends with exit 3 unless each find is taken away before it writes the next.
    assert not [r for r in rows if r["artifact_type"] == "carve_failed"]
    (vol,) = res.details["volumes"]
    assert vol["scratch_peak_bytes"] > 0


STUB_FLOODS = r"""
import pathlib, sys, time
a = sys.argv[1:]
out = pathlib.Path(a[a.index("/d") + 1] + ".1")
out.mkdir(parents=True)
(out / "f0000100.png").write_bytes(bytes(300 * 1024))
time.sleep(30)
"""


def test_the_carver_is_stopped_when_the_scratch_budget_is_passed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    img = _stub(tmp_path, monkeypatch, STUB_FLOODS)
    monkeypatch.setattr(carve, "SCRATCH_BUDGET", 100 * KIB)
    run = tmp_path / "run"
    ctx, rows = _run(img, run, "index")
    res = carve.MODULE.run(ctx)
    assert res.status == "ok"
    (fail,) = [r for r in rows if r["artifact_type"] == "carve_failed"]
    assert "carving was stopped" in fail["message"] and "scratch budget" in fail["message"]
    assert "stopped by its caller" in fail["text"]
    assert res.counts["volumes_stopped_over_budget"] == 1
    # Fail closed: nothing of the volume is listed, and its scratch folder is gone.
    assert _entries(run) == {}
    assert not (run / "modules" / "carve" / "carved" / "v0").exists()


def test_a_chosen_find_whose_bytes_do_not_match_is_not_kept(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stub's log places its finds on sectors that hold other bytes: read back from there,
    neither matches the hash taken from the carved file, so neither is kept."""
    img = _stub(tmp_path, monkeypatch, STUB_PHOTOREC)
    _screening(monkeypatch)
    run = tmp_path / "run"
    ctx, rows = _run(img, run, "chosen", ("images",))
    res = carve.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    entries = _entries(run)
    assert set(entries) == {sha(GONE), sha(TWIN)}
    part = entries[sha(GONE)]
    # No report from this carver: sectors and sector size come from its log.
    assert part["sector_ranges"] == [[100, 103], [200, 203]] and part["partial"] is True
    assert part["sector_size"] == 4096 and part["id"] == "v0-100"
    assert not any(e["kept"] for e in entries.values())
    fails = [r for r in rows if r["artifact_type"] == "carve_failed"]
    assert len(fails) == 2 and all("was not kept" in r["message"] for r in fails)
    assert all("not the recorded" in r["text"] for r in fails)
    assert res.counts["chosen_failed"] == 2 and "chosen_kept" not in res.counts
    assert not [r for r in rows if r["artifact_type"] == "carved_file"]
    assert _left(run) == set()


def test_write_find_reads_the_recorded_sectors_cut_to_size(tmp_path: Path) -> None:
    src = tmp_path / "src.img"
    blob = bytearray(os.urandom(64 * KIB))
    src.write_bytes(bytes(blob))
    want = bytes(blob[2 * 512 : 4 * 512]) + bytes(blob[10 * 512 : 11 * 512])[:100]
    ctx, _rows = make_ctx(src, tmp_path / "run", "carve", volumes=(Volume(0, 0, len(blob), "x"),))
    entry = {
        "id": "v0-2",
        "type": "png",
        "sector_size": 512,
        "sector_ranges": [[2, 3], [10, 20]],
        "size_bytes": 1124,
        "sha256": sha(want),
    }
    path = carve.write_find(ctx, ctx.target.volumes[0], str(src), entry)
    assert path.name == "v0-2.png" and path.read_bytes() == want
    with pytest.raises(extract.ExtractError, match="not the recorded"):
        carve.write_find(ctx, ctx.target.volumes[0], str(src), {**entry, "sha256": "0" * 64})
    assert not path.exists()
    with pytest.raises(extract.ExtractError, match="no hash"):
        carve.write_find(ctx, ctx.target.volumes[0], str(src), {**entry, "sha256": ""})
    # A type that is not a plain extension never reaches a file name.
    odd = carve.write_find(ctx, ctx.target.volumes[0], str(src), {**entry, "type": "../x"})
    assert odd.name == "v0-2"


def test_unknown_level_fails(tmp_path: Path) -> None:
    img = tmp_path / "i.img"
    img.write_bytes(bytes(4096))
    ctx, _rows = _run(img, tmp_path / "run", "some")
    assert carve.MODULE.run(ctx).status == "failed"


def test_room_for_each_level() -> None:
    gib = 1024**3
    spare, budget = presets.CARVE_SPARE_BYTES, presets.CARVE_INDEX_SCRATCH_BYTES
    assert presets.CARVE_LEVELS == ("no", "index", "chosen", "all")
    assert set(presets.CARVE_HELP) == set(presets.CARVE_LEVELS)
    # Listing needs the same room whatever the size of the drive.
    for size in (10 * gib, 4000 * gib):
        assert presets.carve_estimate("index", size).output_bytes == budget + spare
    assert presets.carve_estimate("all", 100 * gib).output_bytes == 20 * gib + spare
    assert presets.carve_estimate("chosen", 100 * gib).output_bytes == 20 * gib + spare + budget
    assert presets.carve_estimate("index", 100 * gib, 100 * gib).output_bytes == (
        100 * gib + budget + spare
    )


def test_real_photorec_is_on_this_host_or_these_tests_say_so() -> None:
    if not shutil.which("photorec"):
        pytest.skip("photorec not installed: the real-carver tests above were skipped")
    out = subprocess.run(["photorec", "/version"], capture_output=True, text=True, check=False)
    assert "PhotoRec" in out.stdout + out.stderr


# ----- keeping finds of the index later (task 4H.7) -----


def _more(
    img: Path, run: Path, *, ids: tuple[str, ...] = (), picks: tuple[str, ...] = ()
) -> tuple[Any, list[dict[str, Any]], Any]:
    options = {"preset": "standard", "carve": "chosen", "carve_pick": list(picks)}
    options["carve_ids"] = list(ids)
    volumes = (Volume(0, 0, img.stat().st_size, "xfs"),)
    ctx, rows = make_ctx(img, run, "carve", options=options, volumes=volumes)
    return ctx, rows, carve.MORE.run(with_limits(ctx))


@needs_photorec
def test_finds_of_an_index_are_kept_later_from_their_sectors(
    plain: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = tmp_path / "run"
    _screening(monkeypatch)
    monkeypatch.setattr(carve, "INDEX_FILE_CAP", 64 * KIB)
    ctx, _rows = _run(plain, run, "index")
    assert carve.MODULE.run(ctx).status == "ok"
    entries = _entries(run)
    assert not any(e["kept"] for e in entries.values()) and _left(run) & set(entries) == set()
    big, gone = entries[sha(BIG)]["id"], entries[sha(GONE)]["id"]

    def carver(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("the carver does not run again")

    monkeypatch.setattr(carve, "run_photorec", carver, raising=False)
    _ctx, rows, res = _more(plain, run, ids=(big,))
    assert res.status == "ok", res.reason
    assert res.counts == {"chosen_kept": 1} or res.counts["chosen_kept"] == 1
    assert res.details == {"asked_ids": [big], "picked": [], "chosen": 1}
    (kept,) = [r for r in rows if r["artifact_type"] == "carved_file"]
    assert kept["sha256"] == sha(BIG) and _left(run) & set(entries) == {sha(BIG)}
    assert (run / kept["path"].lstrip("/")).read_bytes() == BIG
    entries = _entries(run)
    assert entries[sha(BIG)]["kept"] and not entries[sha(GONE)]["kept"]
    lines = [c for c in iter_files(run, include_carved=True) if c["volume_index"] == -1]
    assert [c["carve_id"] for c in lines] == [big]

    # By kind this time: the one already kept is counted, not written or listed twice.
    _ctx, rows, res = _more(plain, run, ids=(gone,), picks=("images",))
    assert res.status == "ok", res.reason
    assert res.counts["already_kept"] == 1 and res.counts["chosen_kept"] == 3
    assert {r["sha256"] for r in rows if r["artifact_type"] == "carved_file"} == set(entries) - {
        sha(BIG)
    }
    assert all(e["kept"] for e in _entries(run).values())
    lines = [c for c in iter_files(run, include_carved=True) if c["volume_index"] == -1]
    assert len(lines) == 4 and big in {c["carve_id"] for c in lines}
    # New kept pictures are screened like any carved file; the earlier one is not screened again.
    screened = {r["sha256"] for r in rows if r["artifact_type"] == "screen_nudity"}
    assert sha(GONE) in screened and sha(BIG) not in screened

    _ctx, rows, res = _more(plain, run, picks=("images",))
    assert res.status == "ok" and res.counts == {"already_kept": 4}
    assert [r for r in rows if r["artifact_type"] == "carved_file"] == []


@needs_photorec
def test_a_find_that_cannot_be_read_again_is_reported_not_kept(
    plain: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    run = tmp_path / "run"
    _screening(monkeypatch)
    ctx, _rows = _run(plain, run, "index")
    assert carve.MODULE.run(ctx).status == "ok"
    entries = _entries(run)
    gone, twin, live = (entries[sha(d)] for d in (GONE, TWIN, LIVE))

    _ctx, rows, res = _more(plain, run, ids=("no-such-id",))
    assert res.status == "failed" and "no-such-id" in res.reason and rows == []

    # The bytes under a find have changed since it was listed: not kept, and said so.
    blob = bytearray(plain.read_bytes())
    blob[2 * MIB + 40] ^= 0xFF
    plain.write_bytes(bytes(blob))
    _ctx, rows, res = _more(plain, run, ids=(gone["id"], twin["id"]))
    assert res.status == "ok", res.reason
    assert res.counts["chosen_failed"] == 1 and res.counts["chosen_kept"] == 1
    (failed,) = [r for r in rows if r["artifact_type"] == "carve_failed"]
    assert gone["id"] in failed["message"]
    assert not _entries(run)[sha(GONE)]["kept"] and _left(run) & set(entries) == {sha(TWIN)}

    # An entry listed from a copy of the unused space has no sectors on the target to read.
    index = run / "modules" / "carve" / carve.INDEX_NAME
    lines = [json.loads(line) for line in index.read_text().splitlines()]
    for entry in lines:
        if entry["id"] == live["id"]:
            entry["carve_method"] = carveplan.COPY
    index.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in lines))
    _ctx, rows, res = _more(plain, run, ids=(live["id"],))
    assert res.status == "ok" and res.counts == {"chosen_failed": 1}
    (failed,) = [r for r in rows if r["artifact_type"] == "carve_failed"]
    assert "copy of the unused space" in failed["text"]

    (run / "modules" / "carve" / carve.INDEX_NAME).unlink()
    _ctx, _rows, res = _more(plain, run, picks=("images",))
    assert res.status == "failed" and carve.INDEX_NAME in res.reason
