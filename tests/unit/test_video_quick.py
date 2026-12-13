"""Task 4N.11: quick video screening. A run samples key frames of each video; a sample never
clears a video, and the whole-video screening, transcript and description are made on request
(``VideoMore``, in the on-request step ``describe_more``)."""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
from test_module_images import NEUTRAL, STUB_SCORES, LlamaStub, media_ctx, stage_inventory
from test_module_video import ai_setup, make_video, run_dir  # noqa: F401 - fixtures
from test_screen_video_coverage import _red_screener, _runner, _thr

from airlock_ai import config as cfgmod
from airlock_ai import video as aivideo
from airlock_common import ui
from forensic_analyze import cli, estimate, media, videomore
from forensic_analyze.modules import video

pytestmark = pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="needs ffmpeg")

CUT, CALM = "/Videos/cut.mp4", "/Videos/sub/calm.mp4"


def _keyed_video(out: Path, *segments: tuple[str, int]) -> Path:
    """Colour segments at 5 frames a second with a key frame every second."""
    args = ["ffmpeg", "-nostdin", "-loglevel", "error", "-y"]
    for colour, seconds in segments:
        args += ["-f", "lavfi", "-i", f"color=c={colour}:s=64x64:d={seconds}:r=5"]
    n = len(segments)
    chain = "".join(f"[{i}:v]" for i in range(n)) + f"concat=n={n}:v=1:a=0,format=yuv420p[v]"
    args += ["-filter_complex", chain, "-map", "[v]", "-c:v", "libx264", "-g", "5",
             "-sc_threshold", "0", str(out)]  # fmt: skip
    subprocess.run(args, check=True)
    return out


def test_the_sample_interval_spreads_the_frames_over_the_video() -> None:
    thr = _thr(frame_interval_s=2.0)
    assert aivideo.sample_interval(120.0, thr, 20) == pytest.approx(6.0)
    assert aivideo.sample_interval(7200.0, thr, 20) == pytest.approx(360.0)
    assert aivideo.sample_interval(10.0, thr, 20) == pytest.approx(2.0)  # never closer than this
    assert aivideo.sample_interval(0.0, thr, 20) == pytest.approx(2.0)  # length not known
    assert cfgmod.sample_frames({"video": {"sample_frames": 0}}) == 1
    assert cfgmod.sample_frames(cfgmod.DEFAULT_AI_CONFIG) == 20


def test_a_sample_reads_key_frames_only_and_never_clears(tmp_path: Path, monkeypatch) -> None:
    pytest.importorskip("PIL")
    monkeypatch.setattr(aivideo, "screen_paths", _red_screener)
    seen: list[list[str]] = []

    def runner(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen.append([str(a) for a in argv])
        return _runner(argv, **kw)

    thr = _thr(frame_interval_s=2.0)
    calm = _keyed_video(tmp_path / "calm.mp4", ("blue", 20))
    vs = aivideo.screen_video(calm, "a" * 64, runner, tmp_path / "w", thr, sample=4)
    cov = vs.coverage
    assert cov is not None and cov.sampled and not cov.complete
    assert (cov.frames, cov.interval_s, cov.start_s, cov.end_s) == (4, 5.0, 0.0, 15.0)
    # Nothing flagged in the sample is still not a clearance (fail closed).
    assert vs.result.verdict == "error" and not vs.result.cleared and vs.sampled_only
    assert "a sample of 4 key frames" in vs.note() and "not the whole video" in vs.result.error
    (argv,) = [a for a in seen if a[0] == "ffmpeg" and "-vf" in a]
    assert argv.index("-skip_frame") < argv.index("-i")  # an input option: only key frames
    assert argv[argv.index("-skip_frame") + 1] == "nokey"
    assert "gte(t-prev_selected_t" in argv[argv.index("-vf") + 1]
    assert not (tmp_path / "w" / f"frames-{'a' * 16}").exists()  # frames are temporary

    # A flagged frame in the sample flags the video: it is not "sampled only".
    late = _keyed_video(tmp_path / "late.mp4", ("blue", 12), ("red", 8))
    vs = aivideo.screen_video(late, "b" * 64, runner, tmp_path / "w", thr, sample=4)
    assert vs.result.verdict == "flagged" and not vs.sampled_only
    # The full screening of the calm one clears it, as before.
    vs = aivideo.screen_video(calm, "a" * 64, runner, tmp_path / "w", thr)
    assert vs.result.cleared and not vs.sampled_only


def _save(run: Path, module: str, rows: list[dict[str, Any]]) -> None:
    """What the runner does with a step's rows: they are the step's part file."""
    part = run / "modules" / module / "findings.part.jsonl"
    with open(part, "a", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, sort_keys=True) + "\n")


def _files(root: Path) -> list[Path]:
    return [p for p in root.rglob("*") if p.is_file() and "export" in p.parts]


@pytest.fixture
def quick_run(run_dir: Path, tmp_path: Path, monkeypatch, ai_setup: LlamaStub):  # noqa: F811
    """A finished quick video step over two videos; the full screening would flag ``CUT``."""
    cut = make_video(tmp_path / "cut.mp4", NEUTRAL / "landscape.png", NEUTRAL / "shapes-circle.png")
    calm = make_video(tmp_path / "calm.mp4", NEUTRAL / "landscape.png")
    stage_inventory(run_dir, {CUT: cut, CALM: calm}, monkeypatch)
    # One key frame (the first): the frame the stub flags by name is then new to the full
    # screening, not one whose score the sample already holds.
    monkeypatch.setattr(cfgmod, "sample_frames", lambda cfg=None: 1)
    ctx, rows = media_ctx(run_dir, "video")  # no option given: quick is the default
    res = video.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    _save(run_dir, "video", rows)
    return {"run": run_dir, "ctx": ctx, "rows": rows, "res": res, "tmp": tmp_path}


def test_a_quick_run_samples_each_video_and_keeps_none(quick_run: dict[str, Any]) -> None:
    res, rows, ctx, tmp = (quick_run[k] for k in ("res", "rows", "ctx", "tmp"))
    assert res.counts["sampled"] == 2
    assert not res.counts.get("cleared") and not res.counts.get("flagged")
    assert not _files(ctx.workdir) and not list(ctx.workdir.rglob("*.png"))
    kinds = [r["artifact_type"] for r in rows]
    assert kinds.count("screen_sampled") == 2 and kinds.count("screen_sampled_labels") == 2
    assert not {"screen_nudity", "screen_labels"} & set(kinds)  # nothing reads as a clearance
    for row in rows:
        if row["artifact_type"] in media.SAMPLED_TYPES:
            assert row["derivation"] == "ai_generated" and row.get("sensitive_flag") is None
            assert "sampled, not cleared" in row["message"]
            assert "cleared." not in row["message"].replace("not cleared.", "")
    lab = {r["path"]: r for r in rows if r["artifact_type"] == "screen_sampled_labels"}
    assert "a sample of" in lab[CALM]["text"] and "key frames" in lab[CALM]["text"]
    (told,) = [r for r in rows if r["artifact_type"] == "video_sample"]
    assert "2 videos were sampled" in told["message"] and "not a clearance" in told["message"]
    assert media.VIDEO_MORE_ENTRY in told["message"] and "--video-more" in told["message"]
    # Handled as unscreened: nothing transcribed, nothing described.
    assert not [r for r in rows if r["artifact_type"].startswith("ai_")]
    assert not (tmp / "whisper-python.calls").exists()
    assert not (tmp / "llama/bin/llama-mtmd-cli.calls").exists()
    # A sample is not a result to reuse: no whole-video verdict is saved for a later run.
    saved = ctx.workdir / media.SCREEN_MEMO
    kept = saved.read_text(encoding="utf-8").splitlines() if saved.exists() else []
    shas = {r["sha256"] for r in rows if r["artifact_type"] == "screen_sampled"}
    assert len(shas) == 2 and not [k for k in kept if json.loads(k).get("sha256") in shas]


def test_a_flagged_sample_frame_flags_the_video(
    run_dir: Path,  # noqa: F811
    tmp_path: Path,
    monkeypatch,
    ai_setup: LlamaStub,  # noqa: F811
) -> None:
    scores = json.loads(STUB_SCORES.read_text(encoding="utf-8"))
    scores["files"]["k_000001.png"] = {"labels": {"neutral": 0.1, "violence": 0.88}, "nudity": 0.0}
    mine = tmp_path / "scores.json"
    mine.write_text(json.dumps(scores), encoding="utf-8")
    monkeypatch.setenv("AIRLOCK_SCREEN_BACKEND", f"stub:{mine}")
    calm = make_video(tmp_path / "calm.mp4", NEUTRAL / "landscape.png")
    stage_inventory(run_dir, {CALM: calm}, monkeypatch)
    ctx, rows = media_ctx(run_dir, "video")
    res = video.MODULE.run(ctx)
    assert res.status == "ok", res.reason
    assert res.counts["flagged"] == 1 and not res.counts.get("sampled")
    (lab,) = [r for r in rows if r["artifact_type"] == "screen_labels"]
    assert lab["sensitive_flag"] is True and lab["label"] == "violence"
    assert not [r for r in rows if r["artifact_type"] in (*media.SAMPLED_TYPES, "video_sample")]
    assert not _files(ctx.workdir)  # a flagged video is never kept


def _more(run: Path, **req: Any) -> tuple[Any, list[dict[str, Any]], Any]:
    ask = {"count": None, "folder": "", **req}
    ctx, rows = media_ctx(run, media.MORE_STEP, options={"preset": "standard", "video_more": ask})
    return video.MORE.run(ctx), rows, ctx


def test_sampled_videos_are_screened_in_full_on_request(quick_run: dict[str, Any]) -> None:
    run, tmp = quick_run["run"], quick_run["tmp"]
    assert {i.entry["path"] for i in video.sampled_left(run)} == {CUT, CALM}
    assert [i.entry["path"] for i in video.sampled_left(run, "Videos/sub")] == [CALM]

    res, rows, ctx = _more(run, folder="Videos/sub")
    assert res.status == "ok", res.reason
    assert (res.counts["videos_asked"], res.counts["videos_cleared"]) == (1, 1)
    assert {r["path"] for r in rows} == {CALM}
    kinds = sorted(r["artifact_type"] for r in rows)
    assert kinds == ["ai_audio_summary", "ai_audio_transcript", "ai_video",
                     "screen_labels", "screen_nudity"]  # fmt: skip
    lab = next(r for r in rows if r["artifact_type"] == "screen_labels")
    assert lab["sensitive_flag"] is False and "screened in full on request" in lab["text"]
    assert "frames screened" in lab["text"]
    assert not _files(ctx.workdir)  # transcribed and described, and no copy kept
    assert len((tmp / "llama/bin/llama-mtmd-cli.calls").read_text().splitlines()) == 1
    _save(run, media.MORE_STEP, rows)
    assert [i.entry["path"] for i in video.sampled_left(run)] == [CUT]

    # The rest: the full screening finds what the sample missed, and the video is flagged.
    res, rows, ctx = _more(run)
    assert res.status == "ok", res.reason
    assert (res.counts["videos_asked"], res.counts["videos_flagged"]) == (1, 1)
    lab = next(r for r in rows if r["artifact_type"] == "screen_labels")
    assert lab["path"] == CUT and lab["sensitive_flag"] is True and lab["label"] == "violence"
    assert not _files(ctx.workdir)
    _save(run, media.MORE_STEP, rows)
    assert video.sampled_left(run) == []
    res, rows, _ = _more(run)
    assert res.status == "ok" and rows == [] and res.counts["videos_asked"] == 0


def test_the_follow_up_shares_the_on_request_step() -> None:
    from forensic_analyze.modules import images  # noqa: PLC0415

    # One step for both follow-ups, so earlier finding IDs never move whichever runs first.
    assert (video.MORE.name, video.MORE.order) == (images.MORE.name, images.MORE.order)
    assert video.MORE.appends and video.MODULE.name == "video"
    assert not video.MORE.quick_pass(None)  # type: ignore[arg-type]


def _args(**kw: Any) -> argparse.Namespace:
    return argparse.Namespace(**{"video_screening": None, "yes": False, "dry_run": False, **kw})


def test_the_wizard_asks_about_videos_only_when_they_are_planned(monkeypatch) -> None:
    asked: list[str] = []

    def choice(_title: str, prompt: str, choices: Any, **kw: Any) -> str:
        asked.append(prompt)
        assert [c[0] for c in choices] == ["quick", "full"] and kw["default"] == "quick"
        return "full"

    monkeypatch.setattr(ui, "ask_choice", choice)
    monkeypatch.setattr(ui, "interactive", lambda: True)
    assert cli.pick_video_screening(_args(), {}, ["inventory", "images"]) == "quick"
    assert cli.pick_video_screening(_args(video_screening="full"), {}, ["video"]) == "full"
    assert cli.pick_video_screening(_args(), {"video_screening": "full"}, ["video"]) == "full"
    assert asked == []
    assert cli.pick_video_screening(_args(), {}, ["inventory", "video"]) == "full"
    assert len(asked) == 1 and "sampled, not as cleared" in asked[0]
    assert media.VIDEO_MORE_ENTRY in asked[0]
    monkeypatch.setattr(ui, "interactive", lambda: False)
    assert cli.pick_video_screening(_args(yes=True), {}, ["video"]) == "quick"
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["--video-screening", "some"])


def test_the_menu_counts_what_waits_from_the_run_record() -> None:
    step = {"name": "video", "status": "ok", "counts": {"sampled": 7}}
    assert videomore.waiting({"modules": [step]}) == 7
    more = {"name": media.MORE_STEP, "details": {"left": 3, "videos_left": 2}}
    assert videomore.waiting({"modules": [step, more]}) == 2
    pictures_only = {"name": media.MORE_STEP, "details": {"left": 3}}
    assert videomore.waiting({"modules": [step, pictures_only]}) == 7
    assert videomore.waiting({"modules": [{**step, "status": "failed"}]}) == 0
    assert videomore.waiting({}) == 0


def test_the_estimate_counts_a_quick_video_in_seconds() -> None:
    gib = 1024**3
    full = estimate.full_video_minutes(100, 20 * gib, "gpu")
    quick = 100 * estimate.QUICK_VIDEO_SECONDS["gpu"] / 60
    assert quick < full / 5
    assert estimate.QUICK_VIDEO_SECONDS["cpu"] > estimate.QUICK_VIDEO_SECONDS["gpu"]


def test_the_menu_asks_which_videos_and_confirms(quick_run: dict[str, Any], monkeypatch) -> None:
    run = quick_run["run"]
    doc = {
        "status": "complete",
        "clock": {"started_utc": "2026-12-13T00:00:00Z"},
        "modules": [{"name": "video", "status": "ok", "counts": {"sampled": 2}}],
    }
    (run / "run.json").write_text(json.dumps(doc), encoding="utf-8")
    out = run.parents[2]
    assert [r for r, _d in videomore.runs(out)] == [run]
    shown: list[str] = []
    answers: dict[str, Any] = {"choice": "all", "text": "1", "yes": True}

    def choice(_title: str, prompt: str, choices: Any, **_kw: Any) -> str:
        shown.extend([prompt, *(text for _value, text in choices)])
        return str(answers["choice"])

    monkeypatch.setattr(ui, "ask_choice", choice)
    monkeypatch.setattr(ui, "ask_text", lambda *_a, **_k: str(answers["text"]))
    monkeypatch.setattr(
        ui, "ask_yes_no", lambda _t, text, **_k: shown.append(text) or answers["yes"]
    )
    monkeypatch.setattr(ui, "info", lambda _t, text: shown.append(text))
    assert videomore.choose(out) == (run, None, "")
    assert "2 videos were sampled, not screened over their whole length" in shown[0]
    assert "Screen 2 videos in full" in shown[-1] and "must be attached" in shown[-1]
    assert "no copy is kept" in shown[-1]
    answers.update(choice="number", text="5")  # more than are waiting: all that are
    assert videomore.choose(out) == (run, 2, "")
    answers.update(text="some")
    assert videomore.choose(out) is None and "not a number" in shown[-1]
    answers.update(choice="folder", text="Videos/sub")
    assert videomore.choose(out) == (run, None, "Videos/sub")
    answers.update(text="Elsewhere")
    assert videomore.choose(out) is None and "No sampled video in that folder" in shown[-1]
    answers.update(choice="all", yes=False)
    assert videomore.choose(out) is None
    answers.update(choice="stop")
    assert videomore.choose(out) is None
    (run / "run.json").write_text(json.dumps({**doc, "status": "running"}), encoding="utf-8")
    assert videomore.choose(out) is None and "No finished run" in shown[-1]
