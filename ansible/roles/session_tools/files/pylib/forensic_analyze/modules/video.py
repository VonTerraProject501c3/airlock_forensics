"""Module ``video`` (task 4C.9): export, mediainfo and ffprobe metadata, frame screening,
and for cleared videos a transcript of the audio track and a description.

Frame screening (``airlock_ai.video``): frames over the whole length (one every 2 s, or
further apart for a video too long for the frame limit) plus scene-change frames and attached
pictures, each scored like an image; any flagged frame flags the video, and the flagged
timestamps and the covered span go in the screening row. A video whose frames do not cover its
whole length is not cleared. Flagged and unscreened videos are deleted from the export folder
at once; they are never transcribed or described. Frames are temporary and deleted right after
scoring.

Quick screening (task 4N.11) is what a run does unless it was asked for the full one (option
``video_screening``: ``quick`` or ``full``): about 20 key frames spread over each video are
scored. A flagged frame flags the video, as above. A video with no flagged frame is **sampled,
not cleared**: its rows say so (``screen_sampled``), and it is handled as an unscreened file
(deleted from the export folder, not transcribed, not described). The whole-video screening,
the transcript and the description are then made on request on the finished run
(:class:`VideoMore`, ``forensic-analyze --video-more``).

A transcript and a whole-video description are made once per content (task 4L.2): the same
sound or video, with the same models and settings, in this run or an earlier usable run of the
case, gets the earlier result.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from airlock_ai import audio as aiaudio
from airlock_ai import config as aicfg
from airlock_ai import llm
from airlock_ai import video as aivideo
from airlock_ai.describe import Describer, DescribeResult, ProcessOutput
from forensic_analyze import media
from forensic_analyze.api import ModuleContext, ModuleResult

SCREENING = ("quick", "full")  # the run option ``video_screening``; quick unless full is asked


class VideoModule(media.MediaModule):
    name = "video"
    title = "Video"
    order = 70
    category = "video"
    kind = "video"
    extensions = aivideo.VIDEO_EXTENSIONS
    max_bytes = 8 * 1024**3
    screen_together = False  # one video after another: see ``screen_batch``
    description = "Video metadata, frame screening, transcripts, and descriptions."

    def metadata(self, ctx: ModuleContext, item: media.MediaItem) -> None:
        media.mediainfo_ffprobe(ctx, item, "video")

    def metadata_rows(self, ctx: ModuleContext, item: media.MediaItem) -> list[dict[str, Any]]:
        if not item.meta_record:
            return []
        name, dur, streams = media.av_summary(item.meta)
        length = f", {dur:.1f} s" if dur is not None else ""
        return [
            media.metadata_row(
                ctx,
                item,
                self.category,
                self.kind,
                f"Video metadata: {name}{length}; {streams}.",
                "ffprobe",
            )
        ]

    def quick_pass(self, ctx: ModuleContext) -> bool:
        """Task 4N.11: whether this step samples each video instead of screening all of it."""
        return str(ctx.options.get("video_screening") or SCREENING[0]) != "full"

    def screen_batch(
        self, ctx: ModuleContext, items: list[media.MediaItem], thr: aicfg.Thresholds
    ) -> None:
        run_tool = media.ctx_runner(ctx)
        sample = aicfg.sample_frames() if self.quick_pass(ctx) else 0
        for item in items:
            media.check_escalated(ctx)
            media.need_path(item)
            fp = item.meta.get("ffprobe") if item.meta else None
            vs = aivideo.screen_video(
                item.path.resolve(),
                item.sha256,
                run_tool,
                ctx.workdir / "screen",
                thr,
                probed=aivideo.probe_from_json(fp) if isinstance(fp, dict) else None,
                sample=sample,
            )
            item.screen = vs.result
            item.screen_note = vs.note()
            item.meta["_sampled"] = vs.sampled_only

    def screen_rows(self, item: media.MediaItem, thr: aicfg.Thresholds) -> list[dict[str, Any]]:
        if item.screen is not None and item.meta.get("_sampled"):
            extra = self.screen_extra(item)
            return media.sampled_rows(item, item.screen, self.category, thr, extra=extra)
        return super().screen_rows(item, thr)

    def _dispose(
        self, ctx: ModuleContext, item: media.MediaItem, export_dir: Path, counts: Counter[str]
    ) -> None:
        """A sampled video is handled as an unscreened one: its copy is deleted now."""
        if not item.meta.get("_sampled"):
            super()._dispose(ctx, item, export_dir, counts)
            return
        if item.carved:
            media.remove_carved(ctx, item, "sampled")
            counts["carved_removed"] += 1
        else:
            media.discard(item)
        counts["sampled"] += 1

    def _process(
        self,
        ctx: ModuleContext,
        items: list[media.MediaItem],
        counts: Counter[str],
        *,
        extra_pass: bool,
    ) -> None:
        before = counts["sampled"]
        super()._process(ctx, items, counts, extra_pass=extra_pass)
        if counts["sampled"] > before:
            ctx.emit(_sampled_row(counts["sampled"] - before, carved=any(i.carved for i in items)))

    def kept_extras(
        self, ctx: ModuleContext, item: media.MediaItem, counts: Counter[str]
    ) -> list[dict[str, Any] | DescribeResult]:
        """Transcript of a cleared video's audio track (speech model only, no server)."""
        path = media.need_path(item)
        if not media.has_sound(item):
            counts["no_sound"] += 1
            return []
        work = ctx.workdir / "ai-work"
        wav = aivideo.extract_audio(path, work / f"{path.name}.wav", media.ctx_runner(ctx))
        if wav is None:
            return []
        try:
            tr = aiaudio.transcribe(
                wav, media.ctx_runner(ctx), work, memo=media.transcript_memo(ctx)
            )
        finally:
            wav.unlink(missing_ok=True)
        media.log_transcript_error(ctx, item, tr)
        item.meta["_transcript"] = tr
        counts["transcripts"] += 1 if tr.text else 0
        counts["transcripts_reused"] += 1 if tr.reused_from else 0
        res = aiaudio.transcript_results(path, item.sha256, tr, None, DescribeResult, ProcessOutput)
        media.save_transcript(ctx, item, res.results)
        return list(res.results)

    def describe(
        self, ctx: ModuleContext, item: media.MediaItem, d: Describer, counts: Counter[str]
    ) -> list[DescribeResult]:
        path = media.need_path(item)
        out: list[DescribeResult] = []
        tr = item.meta.get("_transcript")
        if tr is not None and tr.text:
            out.append(
                d.text_or_error(
                    tr.text,
                    str(path),
                    item.sha256,
                    kind="audio_summary",
                    prompt_id="summarize_transcript",
                    data_kind="transcript",
                )
            )
        fp = item.meta.get("ffprobe") if item.meta else None
        try:
            out.append(
                aivideo.describe_video(
                    path,
                    item.sha256,
                    media.ctx_runner(ctx, gpu=True),
                    d,
                    ctx.workdir / "ai-work",
                    probed=aivideo.probe_from_json(fp) if isinstance(fp, dict) else None,
                )
            )
        except llm.LlmError as exc:
            out.append(
                DescribeResult(
                    str(path), item.sha256, "video", "error", tier=d.tier, detail=str(exc)
                )
            )
        return out


def _sampled_row(sampled: int, *, carved: bool) -> dict[str, Any]:
    """The one row that says how many videos were only sampled, and how to screen them."""
    how = (
        "They were carved, and the follow-up does not cover carved videos: a new run with "
        "--video-screening full screens every one over its whole length."
        if carved
        else f"To screen them over their whole length, with a transcript and a description of "
        f'each cleared one, choose "{media.VIDEO_MORE_ENTRY}" from the menu, or run: '
        f"{media.VIDEO_MORE_COMMAND}"
    )
    return {
        "category": VideoModule.category,
        "artifact_type": "video_sample",
        "message": f"{sampled:,} videos were sampled, not screened over their whole length: "
        f"about {aicfg.sample_frames()} key frames of each were scored and none was flagged. "
        "That is not a clearance. They are handled as unscreened: no copy was kept, and none "
        f"was transcribed or described. {how}",
        "derivation": "observed",
        "source_tool": "evidence-screen",
        "tool_version": "none",
        "parser": "forensic_analyze.media",
    }


# -- whole-video screening on request (task 4N.11) ---------------------------------------------


def sampled_left(run_dir: Path, folder: str = "") -> list[media.MediaItem]:
    """The videos of a finished run that its video step only sampled and that no follow-up
    has screened since, in the step's order; only those in ``folder`` when one is given.

    Read from the rows the run already has: a video counts when the video step gave it a
    ``screen_sampled`` row and the on-request step has no row for it yet.
    """
    sampled: set[str] = set()
    done: set[str] = set()
    for name, into in ((VideoModule.name, sampled), (media.MORE_STEP, done)):
        part = run_dir / "modules" / name / "findings.part.jsonl"
        if not part.is_file():
            continue
        with open(part, encoding="utf-8") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                ref = row.get("inode_ref")
                if ref and (into is done or row.get("artifact_type") == media.SAMPLED_TYPES[0]):
                    into.add(ref)
    wanted = sampled - done
    if not wanted or not media.available(run_dir):
        return []
    items = media.select_in(run_dir, VideoModule.extensions, VideoModule.max_bytes, Counter())
    return [
        i
        for i in items
        if media.row_ref(i) in wanted and media.under(str(i.entry.get("path") or ""), folder)
    ]


class VideoMore(VideoModule):
    """Follow-up to a finished run: screen sampled videos over their whole length.

    Options: ``video_more = {"count": N or None, "folder": "" or a folder on the drive}``.
    Each video is copied out again, hashed and screened as a full run screens it. One that is
    cleared is transcribed and described, and its copy deleted; one flagged as not sexual is
    transcribed and described and deleted; any other is deleted at once (fail closed). No copy
    is kept, and the rows the run already has are left as they are: this step's rows are added
    to the on-request step (``describe_more``, order 120), after every other step's.
    """

    name = media.MORE_STEP
    title = "Descriptions on request"
    order = 120
    appends = True
    memory_report = False
    description = "Whole-video screening, transcripts and descriptions of sampled videos."

    def quick_pass(self, ctx: ModuleContext) -> bool:
        return False

    def metadata_rows(self, ctx: ModuleContext, item: media.MediaItem) -> list[dict[str, Any]]:
        return []

    def screen_extra(self, item: media.MediaItem) -> str:
        return "; ".join(
            x for x in (super().screen_extra(item), "screened in full on request") if x
        )

    def run(self, ctx: ModuleContext) -> ModuleResult:
        counts: Counter[str] = Counter()
        try:
            media.check_escalated(ctx)
        except media.Escalated as exc:
            return ModuleResult("failed", str(exc))
        req = ctx.options.get("video_more") or {}
        items = sampled_left(ctx.run_dir, str(req.get("folder") or ""))
        if req.get("count") is not None:
            items = media.first_in_order(items, int(req["count"]))
        counts["asked"] = len(items)
        try:
            self._process(ctx, items, counts, extra_pass=False)
        except media.Escalated as exc:
            return ModuleResult("failed", str(exc), _video_counts(counts))
        return ModuleResult("ok", "", _video_counts(counts))

    def _dispose(
        self, ctx: ModuleContext, item: media.MediaItem, export_dir: Path, counts: Counter[str]
    ) -> None:
        res = item.screen
        if res is not None and res.cleared:
            counts["cleared"] += 1
            item.describe_then_drop = "on_request"  # transcribed, described, then deleted
            return
        if res is not None and res.describable:
            counts["flagged"] += 1
            item.describe_then_drop = "flagged"
            return
        media.discard(item)
        counts["flagged" if res is not None and res.flagged else "not_screened"] += 1


def _video_counts(counts: Counter[str]) -> dict[str, int]:
    """The step's record also holds the picture follow-ups' counts: these say "videos"."""
    return {f"videos_{k}": v for k, v in media._plain(counts).items()}


MODULE = VideoModule()
MORE = VideoMore()
