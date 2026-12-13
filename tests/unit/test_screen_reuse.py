"""Screening results reused by picture content (task 4K.9).

On 2026-12-03 review asked that later runs build off what earlier ones did. The same picture
turns up as a file, a carved copy, a thumbnail and again in a later run; screened with the same
models, label prompts and thresholds it gets the same verdict, so it is screened once. Nothing
is reused before the run has screened a batch itself (that is how it knows its models), and a
result from other models or thresholds is never used. Generated neutral pictures only.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

import pytest
from test_module_images import NEUTRAL, STUB_SCORES, media_ctx, run_dir, stage_inventory

from airlock_ai import screen
from forensic_analyze import media, signing
from forensic_analyze.modules import images

CASE_RUN = "R-20261201T120000Z-500001"
PICS = {
    "/Users/u/Pictures/a.png": NEUTRAL / "landscape.png",
    "/Users/u/Pictures/b.png": NEUTRAL / "landscape.png",  # the same picture again
    "/Users/u/Pictures/c.png": NEUTRAL / "shapes-circle.png",
    "/Users/u/Pictures/d.png": NEUTRAL / "text-render.png",  # stub: cannot score
}
pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs openssl")
__all__ = ["run_dir"]  # the images tests' run folder fixture


@pytest.fixture
def scored(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """The SHA-256 of every picture the classifier was asked to score, one batch at a time."""
    seen: list[str] = []
    real = screen.StubBackend.score

    def score(self: Any, items: Any, thresholds: Any) -> Any:
        seen.extend(d for _p, d in items)
        return real(self, items, thresholds)

    monkeypatch.setattr(screen.StubBackend, "score", score)
    monkeypatch.setattr(media, "BATCH", 1)
    return seen


def _run(case: Path, run_id: str, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, list[dict]]:
    run = case / run_id
    (run / "modules").mkdir(parents=True)
    stage_inventory(run, PICS, monkeypatch)
    ctx, rows = media_ctx(run, "images")
    assert images.MODULE.run(ctx).status == "ok"
    return run, rows


def _screening(rows: list[dict]) -> dict[str, str]:
    kinds = ("screen_nudity", "screen_error")
    return {r["path"]: r["message"] for r in rows if r["artifact_type"] in kinds}


def _sign(run: Path) -> None:
    (run / "run.json").write_text(json.dumps({"run_id": run.name, "status": "complete"}),
                                  encoding="utf-8")  # fmt: skip
    signing.hash_and_sign(run, run.parents[2])


def test_the_same_picture_is_screened_once_in_a_run(
    run_dir: Path, scored: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    run, rows = _run(run_dir.parent, "R-20261202T000000Z-111111", monkeypatch)
    msgs = _screening(rows)
    assert "screened in this run with the same models" in msgs["/Users/u/Pictures/b.png"]
    assert "screened in" not in msgs["/Users/u/Pictures/a.png"]
    assert len(scored) == len(set(scored)) == 3  # a, c and d; b was a's picture
    kept = (run / "modules/images" / media.SCREEN_MEMO).read_text(encoding="utf-8").splitlines()
    assert sorted(json.loads(x)["verdict"] for x in kept) == ["cleared", "cleared"]  # no error
    assert "path" not in json.loads(kept[0])  # by content only


def test_a_later_run_uses_what_an_earlier_run_screened(
    run_dir: Path, scored: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    first, _rows = _run(run_dir.parent, CASE_RUN, monkeypatch)
    _sign(first)
    scored.clear()
    _later, rows = _run(run_dir.parent, "R-20261203T000000Z-222222", monkeypatch)
    msgs = _screening(rows)
    # The first batch is screened to learn the models in use; the rest come from the earlier
    # run, except the picture it could not score.
    assert "screened in" not in msgs["/Users/u/Pictures/a.png"]
    assert f"screened in run {CASE_RUN} with the same models" in msgs["/Users/u/Pictures/c.png"]
    assert "screened in" not in msgs["/Users/u/Pictures/d.png"]
    assert len(scored) == 2


def test_nothing_is_reused_from_other_models_or_a_changed_record(
    run_dir: Path, scored: list[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    first, _rows = _run(run_dir.parent, CASE_RUN, monkeypatch)
    _sign(first)
    other = tmp_path / "other-model.json"
    spec = json.loads(STUB_SCORES.read_text(encoding="utf-8"))
    other.write_text(json.dumps({**spec, "model_id": "another classifier"}), encoding="utf-8")
    monkeypatch.setenv("AIRLOCK_SCREEN_BACKEND", f"stub:{other}")
    scored.clear()
    _r, rows = _run(run_dir.parent, "R-20261203T000000Z-222222", monkeypatch)
    assert not [m for p, m in _screening(rows).items() if CASE_RUN in m]
    assert len(scored) == 3  # only b, the same picture as a in this run, is reused
    monkeypatch.setenv("AIRLOCK_SCREEN_BACKEND", f"stub:{STUB_SCORES}")
    memo = first / "modules/images" / media.SCREEN_MEMO
    memo.write_text(memo.read_text(encoding="utf-8").replace('"cleared"', '"flagged"', 1),
                    encoding="utf-8")  # fmt: skip
    events: list[dict] = []
    later = run_dir.parent / "R-20261204T000000Z-333333"
    (later / "modules").mkdir(parents=True)
    ctx, _ = media_ctx(later, "images", events=events)
    assert len(media.screen_memo(ctx)) == 0
    (bad,) = [e for e in events if e["event"] == "screen_memo_run_not_used"]
    assert bad["source_run"] == CASE_RUN and "changed: modules/images/" in bad["why"]
