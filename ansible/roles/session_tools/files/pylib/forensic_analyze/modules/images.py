"""Module ``images`` (task 4C.8): export, exiftool metadata, thumbnail caches, screening,
and descriptions of cleared images.

* Every image the inventory lists (live, deleted, carved) is exported read-only, hashed, and
  read by ``exiftool -j -n -G`` in the sandbox. EXIF capture times become timeline rows (local
  time, offset unknown unless the file records one).
* Each image is screened (NudeNet + SigLIP, ``airlock_ai.screen``). Flagged or unscreened files
  are deleted from the export folder (4B.17): unscreened ones at once, never described; the
  rest after the model describes them (decision log 2026-11-21), those flagged as sexual with
  the clinical prompt and its output check only (``describe_flagged``, task 4H.15).
* Cleared images are described by the local model (``describe_image`` prompt). When the step
  has more pictures than the sample (``describe.sample_pictures`` in the AI configuration), only
  about that many of the cleared ones are described; ``describe_more`` (below) describes more of
  them later, on request (task 4M.7).
* ``thumbcache_*.db`` and ``Thumbs.db`` files (task 4I.28) are read in the sandbox by
  ``parsers/thumbcache.py``, which cuts out each thumbnail. Every thumbnail is screened like any
  picture: a cleared one is kept in ``export/thumbnails/`` with its cache, entry hash or
  original name (Thumbs.db Catalog) and account folder; a flagged or unscreened one is deleted
  at once and only its hashes are recorded. Thumbnails are not described by the model. The
  cache copy itself is deleted. A thumbnail of a deleted picture shows that the picture
  existed, without a copy of the picture.

Nothing here displays an image. Rows carry metadata, counts, scores, and descriptions only.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
from collections import Counter
from pathlib import Path
from typing import Any

from airlock_ai import config as aicfg
from airlock_ai.describe import Describer, DescribeResult
from airlock_ai.screen import IMAGE_EXTENSIONS, ScreenResult, flagged_sexual, screen_paths
from airlock_common import hashing
from forensic_analyze import media
from forensic_analyze.api import ModuleContext, ModuleResult
from forensic_analyze.inventory_index import available, iter_files
from forensic_analyze.parsers import thumbcache

THUMB_NAMES = ("thumbs.db",)
THUMB_PREFIX = "thumbcache_"
THUMB_SKIP = ("thumbcache_idx.db",)  # the index holds no pictures
THUMB_VERSION = "airlock thumbcache 1"
THUMB_BATCH = 256
_THUMB_FILE = re.compile(r"^[0-9]{6}\.(jpg|png|bmp)$")
_ACCOUNT_DIR = re.compile(r"^/?(Users|Documents and Settings)/([^/]+)/", re.IGNORECASE)


def _first(meta: dict[str, Any], tag: str) -> Any:
    """The first value of ``tag`` in any exiftool group (File, PNG, EXIF, ...), sorted."""
    for key in sorted(meta):
        if key.rsplit(":", 1)[-1] == tag and meta[key] not in (None, ""):
            return meta[key]
    return None


class ImagesModule(media.MediaModule):
    name = "images"
    title = "Images"
    order = 60
    category = "images"
    kind = "image"
    extensions = IMAGE_EXTENSIONS
    max_bytes = 200 * 1024**2
    sampled = True  # task 4M.7
    description = "Image metadata, pictures from thumbnail caches, screening, and descriptions."

    def metadata(self, ctx: ModuleContext, item: media.MediaItem) -> None:
        media.need_path(item)
        stem = item.path.name
        out = ctx.workdir / "metadata" / f"{stem}.exiftool.json"
        data = media.run_json_tool(
            ctx, ["exiftool", "-j", "-n", "-G", str(item.path)], out, ok_codes=(0, 1)
        )
        if isinstance(data, list) and data and isinstance(data[0], dict):
            item.meta = data[0]
            item.meta_record = f"modules/{ctx.module}/metadata/{stem}.exiftool.json#0"

    def metadata_rows(self, ctx: ModuleContext, item: media.MediaItem) -> list[dict[str, Any]]:
        if not item.meta:
            return []
        m = item.meta
        error = str(m.get("ExifTool:Error") or "")
        if error:  # task 4M.8: exiftool's own reason (exit 1), e.g. a copy of cleared space
            return [
                media.metadata_row(
                    ctx,
                    item,
                    self.category,
                    self.kind,
                    f"Image metadata: exiftool could not read the file ({error[:120]}).",
                    "exiftool",
                )
            ]
        ftype = str(m.get("File:FileType") or "unknown type")
        w, h = _first(m, "ImageWidth"), _first(m, "ImageHeight")
        dims = f", {w}x{h}" if w and h else ""
        camera = " with camera fields" if m.get("EXIF:Make") or m.get("EXIF:Model") else ""
        gps = " with GPS position" if m.get("EXIF:GPSLatitude") is not None else ""
        rows = [
            media.metadata_row(
                ctx,
                item,
                self.category,
                self.kind,
                f"Image metadata: {ftype}{dims}{camera}{gps}.",
                "exiftool",
            )
        ]
        for key, offset, desc in (
            ("EXIF:DateTimeOriginal", "EXIF:OffsetTimeOriginal", "EXIF DateTimeOriginal"),
            ("EXIF:CreateDate", "EXIF:OffsetTimeDigitized", "EXIF CreateDate"),
        ):
            when = media.exif_datetime(m, key, offset)
            if when is None:
                continue
            rows.append(
                {
                    **media.metadata_row(
                        ctx,
                        item,
                        self.category,
                        self.kind,
                        f"Image capture time recorded in the file ({desc}).",
                        "exiftool",
                    ),
                    "artifact_type": "image_exif_time",
                    "datetime": when[0],
                    "timestamp_desc": desc,
                    "tz_basis": when[1],
                }
            )
        return rows

    def screen_batch(
        self, ctx: ModuleContext, items: list[media.MediaItem], thr: aicfg.Thresholds
    ) -> None:
        paths = [i.path for i in items if i.path is not None]
        known = {str(i.path.resolve()): i.sha256 for i in items if i.path is not None}
        results = screen_paths(
            [p.resolve() for p in paths],
            None,
            thr,
            run_tool=media.ctx_runner(ctx),
            workdir=ctx.workdir / "screen",
            known_sha256=known,
        )
        for item, res in zip([i for i in items if i.path is not None], results, strict=True):
            item.screen = res

    def describe(
        self, ctx: ModuleContext, item: media.MediaItem, d: Describer, counts: Counter[str]
    ) -> list[DescribeResult]:
        media.need_path(item)
        res = item.screen
        if res is not None and flagged_sexual(res.verdict, res.category):
            return [d.flagged_image(item.path, item.sha256)]  # task 4H.15
        return [d.image(item.path, item.sha256)]

    def extra_pass(self, ctx: ModuleContext, counts: Counter[str]) -> None:
        caches = []
        for e in iter_files(ctx.run_dir, extensions=[".db"]):
            name = str(e.get("path", "")).rsplit("/", 1)[-1].lower()
            if name in THUMB_SKIP:
                continue
            if name in THUMB_NAMES or name.startswith(THUMB_PREFIX):
                caches.append(media.MediaItem(e))
        caches.sort(key=lambda i: (int(i.entry.get("volume_index", 0)), str(i.entry["path"])))
        pending = ctx.workdir / "export" / ".pending" / "thumbs"
        thr = aicfg.load_thresholds()
        try:
            for item in caches:
                self._thumb_cache(ctx, item, pending, thr, counts)
        finally:
            shutil.rmtree(pending, ignore_errors=True)

    def _read_cache(self, ctx: ModuleContext, item: media.MediaItem, out: Path) -> dict[str, Any]:
        """Run the stand-alone parser in the sandbox; the JSON it prints."""
        script = Path(thumbcache.__file__).resolve()
        try:
            cp = ctx.tool(
                [sys.executable, "-I", str(script), str(item.path), str(out)],
                timeout=600,
                extra_ro=[str(script.parent)],
            )
            if cp.returncode != 0:
                return {"error": f"the cache reader exited {cp.returncode}"}
            doc = json.loads(cp.stdout or "{}")
            return doc if isinstance(doc, dict) else {"error": "the cache reader gave no result"}
        except (ValueError, OSError) as exc:
            return {"error": str(exc)[:300]}

    def _thumb_items(
        self, item: media.MediaItem, out: Path, info: dict[str, Any]
    ) -> list[media.MediaItem]:
        items = []
        for t in info.get("thumbs") or []:
            name = str(t.get("file", "")) if isinstance(t, dict) else ""
            p = out / name
            if not _THUMB_FILE.match(name) or not p.is_file():
                continue
            h = hashing.hash_file(p)
            entry = {**item.entry, "size_bytes": p.stat().st_size}
            ti = media.MediaItem(entry, path=p, sha256=h["sha256"], md5=h["md5"])
            ti.meta = {"thumb": t}
            items.append(ti)
        return items

    def _thumb_cache(
        self,
        ctx: ModuleContext,
        item: media.MediaItem,
        pending: Path,
        thr: aicfg.Thresholds,
        counts: Counter[str],
    ) -> None:
        media.check_escalated(ctx)
        media.export_item(ctx, item, pending)
        if item.error or item.path is None:
            counts["thumbcache_errors"] += 1
            return
        out = pending / f"{item.path.name}.d"
        try:
            info = self._read_cache(ctx, item, out)
        finally:
            media.discard(item)  # the cache copy itself is never kept
        counts["thumbcache_files"] += 1
        # The reader's listing (no pictures in it) stays as the record the rows cite.
        listing = (
            ctx.workdir
            / "thumbcache"
            / (f"v{item.entry.get('volume_index')}_{item.entry.get('inode')}.json")
        )
        listing.parent.mkdir(parents=True, exist_ok=True)
        listing.write_text(json.dumps(info, sort_keys=True, indent=1) + "\n", encoding="utf-8")
        rel = listing.relative_to(ctx.run_dir).as_posix()
        thumbs = self._thumb_items(item, out, info)
        counts["thumbcache_entries"] += len(thumbs)
        for start in range(0, len(thumbs), THUMB_BATCH):
            batch = thumbs[start : start + THUMB_BATCH]
            media.check_escalated(ctx)
            try:
                self.screen_batch(ctx, batch, thr)
            except media.Escalated:
                raise
            except Exception as exc:  # unscreened is not cleared: all of the batch is deleted
                for ti in batch:
                    ti.screen = ScreenResult(
                        str(ti.path), ti.sha256, "error", error=f"not screened: {exc}"[:300]
                    )
        m = _ACCOUNT_DIR.match(str(item.entry.get("path", "")))
        folder = f" It is in the account folder {m.group(1)}/{m.group(2)}." if m else ""
        fmt = f"{info.get('format', 'unknown')} {info.get('version') or ''}".strip()
        tally: Counter[str] = Counter()
        kept_dir = ctx.workdir / "export" / "thumbnails"
        for ti in thumbs:
            why = self._keep_thumb(ctx, item, ti, kept_dir)
            tally[why] += 1
            counts[f"thumbnails_{why}"] += 1
            ctx.emit(self._thumb_row(ctx, ti, fmt, why, folder, rel))
            if ti.screen is not None:
                for row in media.screening_rows(
                    ti, ti.screen, self.category, thr, extra="picture from a thumbnail cache"
                ):
                    ctx.emit(row)  # fmt: skip
        if info.get("error"):
            msg = f"Thumbnail cache could not be read: {info['error']}.{folder}"
        else:
            msg = (
                f"Thumbnail cache ({fmt}): {len(thumbs)} pictures read; {tally['kept']} cleared "
                f"by screening and kept, {tally['flagged']} flagged and not kept, "
                f"{tally['not_screened']} not screened and not kept.{folder}"
            )
        ctx.emit(
            {
                **media.base_row(item, self.category),
                "artifact_type": "thumbnail_cache",
                "message": msg,
                "derivation": "observed",
                "source_tool": "forensic-analyze",
                "tool_version": THUMB_VERSION,
                "parser": "airlock.thumbcache",
                "source_record": f"{rel}#all",
            }
        )

    def _keep_thumb(
        self, ctx: ModuleContext, cache: media.MediaItem, ti: media.MediaItem, kept_dir: Path
    ) -> str:
        """Move a cleared thumbnail to ``export/thumbnails``; delete any other at once."""
        res = ti.screen
        if ti.path is None:
            return "not_screened"
        if res is not None and res.cleared:
            t = ti.meta["thumb"]
            kept_dir.mkdir(parents=True, exist_ok=True)
            stem = f"v{cache.entry.get('volume_index')}_{cache.entry.get('inode')}"
            dest = kept_dir / f"{stem}_{t.get('file')}"
            ti.path.replace(dest)
            ti.path = dest
            ti.kept = True
            ti.meta["kept_copy"] = dest.relative_to(ctx.run_dir).as_posix()
            return "kept"
        media.discard(ti)
        return "flagged" if res is not None and res.flagged else "not_screened"

    def _thumb_row(  # noqa: PLR0917 - the thumbnail and what the cache row says about it
        self, ctx: ModuleContext, ti: media.MediaItem, fmt: str, why: str, folder: str, rel: str
    ) -> dict[str, Any]:
        t = ti.meta["thumb"]
        orig = str(t.get("original_name") or "")
        what = f"entry {t.get('entry')}" + (f", original name {orig!r}" if orig else "")
        if t.get("width") and t.get("height"):
            what += f", {t['width']}x{t['height']}"
        outcome = {
            "kept": f"Screened and cleared; kept as {ti.meta.get('kept_copy')}.",
            "flagged": "Flagged by the screening models; deleted at once and never shown. Do "
            "not try to recover it to look at it. Only its hashes are recorded.",
            "not_screened": "It could not be screened, so it was deleted at once. Only its "
            "hashes are recorded.",
        }[why]
        when = t.get("original_modified")
        details = {
            "cache_format": fmt,
            "entry": t.get("entry"),
            "offset": t.get("offset"),
            "original_name": orig or None,
            "width": t.get("width"),
            "height": t.get("height"),
            "kept_copy": ti.meta.get("kept_copy"),
        }
        return {
            **media.base_row(ti, self.category),
            "artifact_type": "thumbnail",
            "message": f"Picture from a thumbnail cache ({fmt}; {what}): Windows made this small "
            "copy when the picture was shown in a folder, so the picture existed even if it is "
            f"deleted now.{folder} {outcome}",
            "derivation": "observed",
            "source_tool": "forensic-analyze",
            "tool_version": THUMB_VERSION,
            "parser": "airlock.thumbcache",
            "label": str(t.get("entry") or "") or None,
            "datetime": when,
            "timestamp_desc": "Content Modification Time (original file, Thumbs.db Catalog)"
            if when
            else None,
            "tz_basis": "utc" if when else None,
            "source_record": f"{rel}#entry={t.get('entry')}",
            "text": json.dumps({k: v for k, v in details.items() if v is not None},
                               sort_keys=True),
        }  # fmt: skip


# -- descriptions on request (task 4M.7) --------------------------------------------------------

MORE_NAME = media.MORE_STEP
# Rows that close a picture for the follow-up: it has an answer from the model already, or it
# was not cleared (flagged rows carry ``sensitive_flag``).
_ANSWERED = frozenset({"ai_image", "model_declined", "ai_description_withheld"})
_NOT_CLEARED = frozenset({"screen_error", "image_export_error", "image_not_analysed"})


_row_ref = media.row_ref
_under = media.under
first_in_order = media.first_in_order


def undescribed(run_dir: Path, folder: str = "") -> list[media.MediaItem]:
    """The pictures of a finished run that its picture step cleared and that have no answer
    from the model yet, in the step's order; only those in ``folder`` when one is given.

    Read from the rows the run already has: a picture counts only when its screening row says
    it was not flagged, and no later row flags it, reports it unscreened, or describes it.
    """
    cleared: set[str] = set()
    closed: set[str] = set()
    for name in (ImagesModule.name, MORE_NAME):
        part = run_dir / "modules" / name / "findings.part.jsonl"
        if not part.is_file():
            continue
        with open(part, encoding="utf-8") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                ref, kind = row.get("inode_ref"), row.get("artifact_type")
                if not ref:
                    continue
                if kind in _ANSWERED or kind in _NOT_CLEARED or row.get("sensitive_flag"):
                    closed.add(ref)
                elif kind == "screen_nudity":
                    cleared.add(ref)
    wanted = cleared - closed
    if not wanted or not available(run_dir):
        return []
    items = media.select_in(run_dir, ImagesModule.extensions, ImagesModule.max_bytes, Counter())
    return [
        i for i in items if _row_ref(i) in wanted and _under(str(i.entry.get("path") or ""), folder)
    ]


class DescribeMore(ImagesModule):
    """Follow-up to a finished run: describe cleared pictures its picture step left out.

    Options: ``describe_more = {"count": N or None, "folder": "" or a folder on the drive}``.
    Each picture is copied out again, hashed and screened again (the run's own screening
    result is reused when the picture, the models and the thresholds are the same). One that
    is still cleared is described and its copy deleted; one that is not is deleted at once,
    not described, and gets the new screening rows (fail closed). No copy is kept, nothing is
    read with exiftool again, and the rows the run already has are left as they are: this
    step's rows come after every other step's (order 120).
    """

    name = MORE_NAME
    title = "Descriptions on request"
    order = 120
    appends = True
    sampled = False
    memory_report = False
    description = "Descriptions of cleared pictures the picture step left for later."

    def metadata(self, ctx: ModuleContext, item: media.MediaItem) -> None:
        return

    def metadata_rows(self, ctx: ModuleContext, item: media.MediaItem) -> list[dict[str, Any]]:
        return []

    def describe_wanted(self, ctx: ModuleContext, item: media.MediaItem) -> bool:
        return True

    def no_describer(self, ctx: ModuleContext, session: media.DescribeSession) -> None:
        raise media.DescribeUnavailable(session.reason or "the local model is not available")

    def run(self, ctx: ModuleContext) -> ModuleResult:
        counts: Counter[str] = Counter()
        try:
            media.check_escalated(ctx)
        except media.Escalated as exc:
            return ModuleResult("failed", str(exc))
        req = ctx.options.get("describe_more") or {}
        items = undescribed(ctx.run_dir, str(req.get("folder") or ""))
        if req.get("count") is not None:
            items = first_in_order(items, int(req["count"]))
        counts["asked"] = len(items)
        try:
            self._process(ctx, items, counts, extra_pass=False)
        except (media.Escalated, media.DescribeUnavailable) as exc:
            return ModuleResult("failed", str(exc), media._plain(counts))
        return ModuleResult("ok", "", media._plain(counts))

    def _dispose(
        self, ctx: ModuleContext, item: media.MediaItem, export_dir: Path, counts: Counter[str]
    ) -> None:
        res = item.screen
        if res is not None and res.cleared:
            counts["cleared"] += 1
            item.describe_then_drop = "on_request"  # described, then the copy is deleted
            return
        media.discard(item)
        counts["no_longer_cleared"] += 1

    def _emit_item(
        self,
        ctx: ModuleContext,
        item: media.MediaItem,
        thr: aicfg.Thresholds,
        session: media.DescribeSession,
        counts: Counter[str],
    ) -> None:
        if item.error:
            self._emit_error(ctx, item)
            return
        if not item.describe_then_drop:
            if item.screen is not None:
                extra = "screened again for a description on request"
                for row in media.screening_rows(item, item.screen, self.category, thr, extra=extra):
                    ctx.emit(row)
            return
        try:
            media.check_escalated(ctx)
            self._describe_item(ctx, item, session, counts)
        finally:
            media.discard(item)


MODULE = ImagesModule()
MORE = DescribeMore()
