"""Task 4M.8: what the first full content run left unexplained. A copy that holds only zero
bytes (a deleted picture whose space was cleared) is not screened and its rows say why;
exiftool's own reason for exit 1 is kept; a video with no sound track is not given to ffmpeg
for its sound; a failed transcription's reason reaches the run log at once."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest
from test_module_images import NEUTRAL, media_ctx, stage_inventory
from test_module_video import FULL, ai_setup, make_video  # noqa: F401 - ai_setup is a fixture

from airlock_ai import llm
from forensic_analyze import media
from forensic_analyze.modules import images, video


@pytest.fixture
def run_dir(airlock_env: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    from test_module_images import RUN_ID, STUB_SCORES  # noqa: PLC0415

    monkeypatch.setenv("AIRLOCK_SCREEN_BACKEND", f"stub:{STUB_SCORES}")
    monkeypatch.setenv(llm.URL_ENV, "http://127.0.0.1:9")  # nothing listens
    monkeypatch.setenv(llm.NO_START_ENV, "1")
    d = airlock_env / "output" / "cases" / "C1" / RUN_ID
    (d / "modules").mkdir(parents=True)
    return d


def test_only_zeros(tmp_path: Path):
    empty, zeros, late = tmp_path / "empty", tmp_path / "zeros", tmp_path / "late"
    empty.write_bytes(b"")
    zeros.write_bytes(bytes(3 * 1024 * 1024))
    late.write_bytes(bytes(2 * 1024 * 1024) + b"\x01")
    assert media.only_zeros(empty) and media.only_zeros(zeros)
    assert not media.only_zeros(late)
    assert not media.only_zeros(NEUTRAL / "landscape.png")
    assert not media.only_zeros(tmp_path / "missing")  # left to the screening


def test_a_copy_of_cleared_space_is_not_screened_and_says_why(
    run_dir: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
):
    blank = tmp_path / "blank.jpg"
    blank.write_bytes(bytes(40_000))
    stage_inventory(
        run_dir,
        {"/Pictures/gone.jpg": blank, "/Pictures/landscape.png": NEUTRAL / "landscape.png"},
        monkeypatch,
        deleted={"/Pictures/gone.jpg"},
    )
    screened: list[str] = []
    real = images.ImagesModule.screen_batch

    def spy(self, ctx, items, thr):
        screened.extend(i.entry["path"] for i in items)
        return real(self, ctx, items, thr)

    monkeypatch.setattr(images.ImagesModule, "screen_batch", spy)
    ctx, rows = media_ctx(run_dir, "images")
    res = images.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert screened == ["/Pictures/landscape.png"]  # the blank copy never reached the classifiers
    assert (res.counts["cleared"], res.counts["not_screened"], res.counts["no_content"]) == (
        1,
        1,
        1,
    )
    (err,) = [r for r in rows if r["artifact_type"] == "screen_error"]
    assert err["path"] == "/Pictures/gone.jpg" and err["allocated"] is False
    assert media.NO_CONTENT in err["message"] and "classifiers" not in err["message"]
    assert "not kept, not described" in err["message"]
    if shutil.which("exiftool"):
        meta = {r["path"]: r["message"] for r in rows if r["artifact_type"] == "image_metadata"}
        assert meta["/Pictures/gone.jpg"] == (
            "Image metadata: exiftool could not read the file (Entire file is binary zeros)."
        )
        assert meta["/Pictures/landscape.png"].startswith("Image metadata: PNG")


WHISPER_FATAL = """#!/usr/bin/env python3
import json, sys
json.dump({"fatal": "RuntimeError: test failure"}, open(sys.argv[4], "w"))
sys.exit(3)
"""


def test_a_video_without_sound_is_not_given_to_ffmpeg_for_its_sound(
    run_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ai_setup,  # noqa: F811
):
    silent = tmp_path / "silent.mp4"
    subprocess.run(
        ["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-loop", "1", "-t", "2", "-i",
         str(NEUTRAL / "landscape.png"), "-r", "10", "-c:v", "libx264", "-pix_fmt", "yuv420p",
         str(silent)],
        check=True,
    )  # fmt: skip
    calls: list[Path] = []
    real = video.aivideo.extract_audio

    def spy(src, out, run_tool):
        calls.append(src)
        return real(src, out, run_tool)

    monkeypatch.setattr(video.aivideo, "extract_audio", spy)
    stage_inventory(run_dir, {"/Videos/silent.mp4": silent}, monkeypatch)
    ctx, _rows = media_ctx(run_dir, "video", options=FULL)
    res = video.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert res.counts["cleared"] == 1 and res.counts["no_sound"] == 1
    assert calls == []


def test_a_failed_transcription_is_in_the_run_log_at_once(
    run_dir: Path,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ai_setup,  # noqa: F811
):
    (tmp_path / "whisper-python").write_text(WHISPER_FATAL, encoding="utf-8")
    tone = make_video(tmp_path / "tone.mp4", NEUTRAL / "landscape.png")
    stage_inventory(run_dir, {"/Videos/tone.mp4": tone}, monkeypatch)
    events: list[dict] = []
    ctx, rows = media_ctx(run_dir, "video", events=events, options=FULL)
    assert video.MODULE.run(ctx).status == "ok"
    (failed,) = [e for e in events if e["event"] == "transcript_failed"]
    assert failed["error"] == "RuntimeError: test failure" and failed["ref"].startswith("v0:")
    assert not [r for r in rows if r["artifact_type"] == "ai_audio_transcript"]


def test_has_sound_tries_when_the_probe_says_nothing():
    item = media.MediaItem(entry={})
    assert media.has_sound(item)  # no probe: try, as before
    item.meta = {"ffprobe": {"streams": [{"codec_type": "video"}]}}
    assert not media.has_sound(item)
    item.meta = {"ffprobe": {"streams": [{"codec_type": "video"}, {"codec_type": "audio"}]}}
    assert media.has_sound(item)
    item.meta = {"ffprobe": {"streams": []}}
    assert media.has_sound(item)
