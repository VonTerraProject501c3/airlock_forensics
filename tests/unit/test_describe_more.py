"""Task 4M.7: a picture step describes a sample of its cleared pictures, the rest on request.

The first full content run spent most of its picture step on descriptions, one for every
cleared picture. Now every picture is still screened, every flagged one that may be described
still is, and of the cleared ones about ``describe.sample_pictures`` are described; the
``describe_more`` step describes more of them later. Pictures here are neutral fixtures with a
few bytes added after the PNG end marker, so each has its own SHA-256.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from test_module_images import (
    NEUTRAL,
    LlamaStub,
    media_ctx,
    run_dir,  # noqa: F401 - fixture
    sha,
    stage_inventory,
    stub_llm,  # noqa: F401 - fixture
)

from airlock_ai import config as cfgmod
from airlock_ai import llm
from forensic_analyze import describemore, media
from forensic_analyze.modules import images

FLAGGED = "/Users/u/Pictures/flagged.png"
CLEARED = [f"/Users/u/{'Other' if i % 4 == 0 else 'Pictures'}/p{i:02}.png" for i in range(19)]
SAMPLE = 5


def _rank(ref: str) -> float:
    return int.from_bytes(hashlib.sha256(ref.encode()).digest()[:8], "big") / 2**64


@pytest.fixture
def staged(run_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:  # noqa: F811
    """Nineteen cleared pictures and one flagged one in the file list; a sample of five."""
    src = tmp_path / "pictures"
    src.mkdir()
    files = {FLAGGED: NEUTRAL / "shapes-squares.png"}  # the stub screening flags it
    for i, path in enumerate(CLEARED):
        files[path] = src / f"p{i:02}.png"
        files[path].write_bytes((NEUTRAL / "landscape.png").read_bytes() + f"#{i}".encode())
    inodes = stage_inventory(run_dir, files, monkeypatch)
    monkeypatch.setattr(cfgmod, "sample_pictures", lambda cfg=None: SAMPLE)
    refs = {path: f"v0:{inode}" for path, inode in inodes.items()}
    picked = {p for p in CLEARED if _rank(refs[p]) * len(files) < SAMPLE}
    assert 0 < len(picked) < len(CLEARED)  # the fixture is a real sample: some in, some out
    return {"run": run_dir, "files": files, "refs": refs, "picked": picked}


def _save(run: Path, module: str, rows: list[dict[str, Any]]) -> None:
    """What the runner does with a step's rows: they are the step's part file."""
    with open(run / "modules" / module / "findings.part.jsonl", "a", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")


def _described(rows: list[dict[str, Any]]) -> set[str]:
    return {r["path"] for r in rows if r["artifact_type"] == "ai_image"}


def _first_run(staged: dict[str, Any], **options: Any) -> tuple[Any, list[dict[str, Any]]]:
    ctx, rows = media_ctx(staged["run"], "images", options={"preset": "standard", **options})
    res = images.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    _save(staged["run"], "images", rows)
    return res, rows


def _more(run: Path, **req: Any) -> tuple[Any, list[dict[str, Any]], Any]:
    ask = {"count": None, "folder": "", **req}
    ctx, rows = media_ctx(
        run, "describe_more", options={"preset": "standard", "describe_more": ask}
    )
    res = images.MORE.run(ctx)
    return res, rows, ctx


def test_the_sample_order_is_fixed_and_a_larger_sample_holds_a_smaller_one() -> None:
    refs = [f"v0:{n}-128-1" for n in range(400)]
    assert media.sample_rank(refs[7]) == _rank(refs[7]) and 0 <= media.sample_rank(refs[7]) < 1
    small = {r for r in refs if media.in_sample(r, 20, len(refs))}
    large = {r for r in refs if media.in_sample(r, 80, len(refs))}
    assert small < large and 5 < len(small) < 45 and 50 < len(large) < 115  # about 20 and 80
    assert all(media.in_sample(r, 400, len(refs)) for r in refs)  # few files: every one
    assert not any(media.in_sample(r, 0, len(refs)) for r in refs)  # a sample of none


def test_a_step_with_many_pictures_describes_the_flagged_one_and_a_sample(
    staged: dict[str, Any],
    stub_llm: LlamaStub,  # noqa: F811
) -> None:
    res, rows = _first_run(staged)
    picked, files = staged["picked"], staged["files"]
    assert (res.counts["cleared"], res.counts["flagged"]) == (19, 1)
    # Every picture was screened, and every cleared copy is kept, described or not.
    assert len([r for r in rows if r["artifact_type"] == "screen_nudity"]) == 20
    kept = [p for p in (staged["run"] / "modules" / "images" / "export").iterdir() if p.is_file()]
    assert len(kept) == 19
    assert _described(rows) == picked | {FLAGGED}
    assert {i for r in stub_llm.requests() for i in r["images"]} == {
        sha(files[p]) for p in picked | {FLAGGED}
    }
    assert res.counts["describe_on_request"] == 19 - len(picked)
    (note,) = [r for r in rows if r["artifact_type"] == "ai_describe_sample"]
    assert note["message"].startswith(f"{19 - len(picked)} cleared pictures were not described")
    assert "a sample of about 5" in note["message"] and "Every one was screened" in note["message"]
    assert media.DESCRIBE_MORE_ENTRY in note["message"] and "--describe-more" in note["message"]
    assert note["derivation"] == "observed" and not note.get("path")


def test_a_run_asked_to_describe_every_picture_takes_no_sample(
    staged: dict[str, Any],
    stub_llm: LlamaStub,  # noqa: F811
) -> None:
    res, rows = _first_run(staged, describe_pictures="all")
    assert _described(rows) == {*CLEARED, FLAGGED}
    assert "describe_on_request" not in res.counts
    assert not [r for r in rows if r["artifact_type"] == "ai_describe_sample"]
    assert images.undescribed(staged["run"]) == []


def test_the_pictures_left_for_later_are_found_from_the_rows(
    staged: dict[str, Any],
    stub_llm: LlamaStub,  # noqa: F811
) -> None:
    run, picked, refs = staged["run"], staged["picked"], staged["refs"]
    assert images.undescribed(run) == []  # no rows yet: nothing is known to be cleared
    _first_run(staged)
    waiting = images.undescribed(run)
    left = set(CLEARED) - picked
    assert {i.entry["path"] for i in waiting} == left  # not the flagged one, not the described
    other = {p for p in left if p.startswith("/Users/u/Other/")}
    assert other and other != left
    for folder in ("/Users/u/Other", "users/u/other/", "Users/U/Other"):
        assert {i.entry["path"] for i in images.undescribed(run, folder)} == other
    assert images.undescribed(run, "/Users/u/Oth") == []  # a folder, not a prefix of a name
    # A number of pictures continues the sample: those next in its order.
    by_rank = sorted(left, key=lambda p: _rank(refs[p]))
    assert {i.entry["path"] for i in images.first_in_order(waiting, 3)} == set(by_rank[:3])
    assert images.first_in_order(waiting, 99) == waiting


def test_more_pictures_are_described_on_request_and_no_copy_is_kept(
    staged: dict[str, Any],
    stub_llm: LlamaStub,  # noqa: F811
) -> None:
    run, picked, refs, files = (staged[k] for k in ("run", "picked", "refs", "files"))
    _first_run(staged)
    left = sorted(set(CLEARED) - picked, key=lambda p: _rank(refs[p]))
    asked_before = len(stub_llm.requests())

    res, rows, ctx = _more(run, count=2)
    assert res.status == "ok", res.reason
    assert (res.counts["asked"], res.counts["cleared"], res.counts["described"]) == (2, 2, 2)
    # Only descriptions: the screening and metadata rows of these pictures are in the run.
    assert {r["artifact_type"] for r in rows} == {"ai_image"} and len(rows) == 2
    assert _described(rows) == set(left[:2])
    assert all(r["derivation"] == "ai_generated" and len(r["prompt_sha256"]) == 64 for r in rows)
    new = stub_llm.requests()[asked_before:]
    assert {i for r in new for i in r["images"]} == {sha(files[p]) for p in left[:2]}
    assert res.counts["screen_reused"] == 2  # the run's screening result, not a second pass
    assert not [p for p in ctx.workdir.rglob("*") if p.is_file() and "export" in p.parts]
    _save(run, "describe_more", rows)
    assert {i.entry["path"] for i in images.undescribed(run)} == set(left[2:])

    # A folder: every waiting picture in it, and nothing outside it.
    other = {p for p in left[2:] if p.startswith("/Users/u/Other/")}
    res, rows, _ = _more(run, folder="Users/u/Other")
    assert res.status == "ok" and _described(rows) == other
    _save(run, "describe_more", rows)
    # No number and no folder: all the rest. Then nothing is waiting.
    res, rows, _ = _more(run)
    assert _described(rows) == set(left[2:]) - other
    _save(run, "describe_more", rows)
    assert images.undescribed(run) == []
    res, rows, _ = _more(run)
    assert res.status == "ok" and rows == [] and res.counts["asked"] == 0


def test_a_request_fails_when_the_model_is_not_there(
    staged: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(llm.URL_ENV, "http://127.0.0.1:9")  # nothing listens
    monkeypatch.setenv(llm.NO_START_ENV, "1")
    _first_run(staged)
    res, rows, ctx = _more(staged["run"], count=3)
    assert res.status == "failed" and "local model is not available" in res.reason
    assert not _described(rows)
    assert not [p for p in ctx.workdir.rglob("*") if p.is_file() and "export" in p.parts]


def test_a_picture_that_is_no_longer_cleared_is_not_described(
    staged: dict[str, Any],
    stub_llm: LlamaStub,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    run = staged["run"]
    _first_run(staged)
    waiting = len(images.undescribed(run))
    # The screening is asked again (no saved result) and now flags every picture.
    for memo in (run / "modules").glob("*/screen-results.jsonl"):
        memo.unlink()
    media._MEMOS.clear()  # a follow-up is a new process: it knows only what the files say
    scores = tmp_path / "flag-all.json"
    scores.write_text(
        json.dumps({"default": {"nudity": 0.0, "labels": {"gore": 0.9}}, "files": {}}),
        encoding="utf-8",
    )
    monkeypatch.setenv("AIRLOCK_SCREEN_BACKEND", f"stub:{scores}")
    asked_before = len(stub_llm.requests())
    res, rows, ctx = _more(run, count=2)
    assert res.status == "ok", res.reason
    assert res.counts["no_longer_cleared"] == 2 and "described" not in res.counts
    assert len(stub_llm.requests()) == asked_before and not _described(rows)
    labels = [r for r in rows if r["artifact_type"] == "screen_labels"]
    assert len(labels) == 2 and all(r["sensitive_flag"] is True for r in labels)
    assert all("screened again for a description on request" in r["text"] for r in labels)
    assert not [p for p in ctx.workdir.rglob("*") if p.is_file() and "export" in p.parts]
    _save(run, "describe_more", rows)
    assert len(images.undescribed(run)) == waiting - 2  # closed: not asked for again


def test_the_step_is_not_one_of_a_run() -> None:
    from forensic_analyze.modules import KNOWN_ORDER, all_modules  # noqa: PLC0415

    assert images.MORE.name == describemore.STEP == "describe_more"
    assert images.MORE.appends is True
    assert images.MORE.order > max(KNOWN_ORDER.values())  # its rows come after every step's
    assert "describe_more" not in {m.name for m in all_modules()}
