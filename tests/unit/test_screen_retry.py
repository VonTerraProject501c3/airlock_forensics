"""A failed screening call is repeated one file at a time (task 4M.2).

In the first full content run one screening call out of fifteen ended at a limit; the step
failed and every result before it was lost. These tests fail a call on purpose and check that
only a file that fails alone is treated as not screened, and that a classifier that fails for
every file still fails the step.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from test_module_images import IMAGES, NEUTRAL, media_ctx, run_dir, sha, stage_inventory

from airlock_ai import llm
from airlock_ai.screen import ScreenError
from forensic_analyze import media
from forensic_analyze.modules import images, video

__all__ = ["run_dir"]

LANDSCAPE = "/Users/u/Pictures/landscape.png"


@pytest.fixture
def no_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(llm.URL_ENV, "http://127.0.0.1:9")  # nothing listens
    monkeypatch.setenv(llm.NO_START_ENV, "1")


def failing(monkeypatch: pytest.MonkeyPatch, fails: Any) -> list[int]:
    """Make ``screen_paths`` raise when ``fails(paths)``; the size of every call made."""
    real, calls = images.screen_paths, []

    def screen_paths(paths: list[Path], *a: Any, **kw: Any) -> Any:
        calls.append(len(paths))
        if fails(paths):
            raise ScreenError("the classifier runner failed (exit 152: no output)")
        return real(paths, *a, **kw)

    monkeypatch.setattr(images, "screen_paths", screen_paths)
    return calls


def test_a_failed_call_is_repeated_one_file_at_a_time(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch, no_model: None
) -> None:
    stage_inventory(run_dir, IMAGES, monkeypatch)
    calls = failing(monkeypatch, lambda paths: len(paths) > 1)
    events: list = []
    ctx, _rows = media_ctx(run_dir, "images", events=events)
    res = images.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert calls == [4, 1, 1, 1, 1]
    # The same result as when the first call works: nothing is lost.
    assert (res.counts["cleared"], res.counts["flagged"], res.counts["not_screened"]) == (2, 1, 1)
    (event,) = [e for e in events if e["event"] == "screen_call_failed"]
    assert event["files"] == 4 and "exit 152" in event["error"]


def test_a_file_that_fails_alone_is_not_screened_and_not_kept(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch, no_model: None
) -> None:
    stage_inventory(run_dir, IMAGES, monkeypatch)
    bad = sha(NEUTRAL / "landscape.png")
    failing(monkeypatch, lambda paths: any(sha(p) == bad for p in paths))
    ctx, rows = media_ctx(run_dir, "images")
    res = images.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert (res.counts["cleared"], res.counts["flagged"], res.counts["not_screened"]) == (1, 1, 2)
    (row,) = [r for r in rows if r["artifact_type"] == "screen_error" and r["path"] == LANDSCAPE]
    assert "Not screened" in row["message"] and "not kept, not described" in row["message"]
    assert "ScreenError" in row["text"] and "exit 152" in row["text"]
    kept = [p for p in (ctx.workdir / "export").rglob("*") if p.is_file()]
    assert [sha(p) for p in kept] == [sha(NEUTRAL / "shapes-circle.png")]  # fail closed


def test_a_classifier_that_fails_for_every_file_still_fails_the_step(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch, no_model: None
) -> None:
    stage_inventory(run_dir, IMAGES, monkeypatch)
    monkeypatch.setattr(media, "SCREEN_FAILS_MAX", 3)
    calls = failing(monkeypatch, lambda paths: True)
    ctx, _rows = media_ctx(run_dir, "images")
    with pytest.raises(ScreenError):
        images.MODULE.run(ctx)
    assert calls == [4, 1, 1, 1]  # three files in a row failed alone: no fourth try
    export = ctx.workdir / "export"
    assert not [p for p in export.rglob("*") if p.is_file()]


def test_a_video_that_fails_is_not_screened_twice(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The video step screens one file after another, so the one that failed is known."""
    ctx, _rows = media_ctx(run_dir, "video")
    items = [media.MediaItem({"path": f"/v/{n}.mp4"}, path=ctx.workdir / f"{n}.mp4") for n in "abc"]
    seen: list[str] = []

    def screen_video(path: Path, *a: Any, **kw: Any) -> Any:
        seen.append(path.name)
        if path.name == "b.mp4":
            raise ScreenError("the classifier runner failed (exit 152: no output)")
        return type(
            "VS", (), {"result": "screened", "sampled_only": False, "note": lambda self: ""}
        )()

    monkeypatch.setattr(video.aivideo, "screen_video", screen_video)
    assert video.MODULE.screen_together is False
    video.MODULE._screen_fails = 0
    video.MODULE._screen(ctx, items, None)  # type: ignore[arg-type]
    assert seen == ["a.mp4", "b.mp4", "c.mp4"]
    assert [i.screen for i in (items[0], items[2])] == ["screened", "screened"]
    assert items[1].screen.verdict == "error" and "exit 152" in items[1].screen.error
