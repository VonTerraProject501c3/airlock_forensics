"""Screening the pictures inside a document (task 4L.1).

A document is kept only when every picture and video inside it clears (fail closed): one
flagged picture flags the document, and a picture that could not be screened, a part that may
hold pictures but could not be opened, or a limit reached keeps it from clearing.

What is looked at, every program in the parser sandbox:

* PDF: ``pdfimages -list`` counts the pictures (refused above :data:`MAX_PICTURES` or
  :data:`MAX_PIXELS`), ``pdfimages -png -j -p`` writes each one out, and ``pdfdetach -saveall``
  writes the files attached to the PDF, which are read like the parts below;
* every other document: ``docparts.py`` (stand-alone, standard library only) cuts out the
  pictures, videos and documents inside it (ZIP members of Office Open XML and OpenDocument
  files, e-mail attachments and inline parts, ``data:`` URIs, RTF pictures, whole pictures
  stored in OLE files such as ``.doc``);
* word-processor, spreadsheet and presentation files that are not ZIP packages (``.doc``,
  ``.xls``, ``.ppt``, RTF, WordPerfect, Works), and ZIP packages holding drawings (EMF, WMF,
  SVG, whose pictures a ZIP member does not show), are also drawn by LibreOffice to PDF and
  that PDF's pictures screened, so what a reader sees is screened too;
* a PDF or Office file attached to a message or a PDF is read one level further; deeper ones
  keep the document from clearing.

Pictures are screened once per SHA-256 (and through the run's screening memory, task 4K.9);
videos inside (a presentation's clip, an attachment) are screened like any video. Everything
cut out is deleted straight after screening.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from airlock_ai import config as cfgmod
from airlock_ai import docparts
from airlock_ai import documents as aidocs
from airlock_ai import video as aivideo
from airlock_ai.screen import ScreenError, ScreenResult, label_prompts_sha256, screen_paths
from airlock_ai.tools import RunTool, tool_dir
from airlock_common import hashing, proc

MAX_PICTURES = 2000
MAX_PIXELS = 2_000_000_000
MAX_VIDEOS = 16
MAX_NESTED = 1  # PDFs and Office files inside a document, read one level further
OFFICE = aidocs.WRITER | aidocs.CALC | aidocs.IMPRESS
SCRIPT = Path(docparts.__file__).resolve()


@dataclass
class DocScreen:
    """The document's screening result (``None``: nothing inside to screen) and a note."""

    result: ScreenResult | None
    pictures: int = 0  # pictures screened, counting repeats
    distinct: int = 0
    videos: int = 0
    drawn: bool = False  # LibreOffice drew it to PDF and that PDF's pictures were screened
    problems: list[str] = field(default_factory=list)
    flagged_where: list[str] = field(default_factory=list)

    def note(self) -> str:
        parts = []
        if self.pictures:
            same = f", {self.distinct} distinct" if self.distinct != self.pictures else ""
            parts.append(f"{_n(self.pictures, 'picture')} inside screened{same}")
        if self.videos:
            parts.append(f"{_n(self.videos, 'video')} inside screened")
        if self.drawn:
            parts.append("drawn by LibreOffice to PDF, its pictures screened too")
        if self.flagged_where:
            parts.append("flagged: " + "; ".join(self.flagged_where[:5]))
        parts += self.problems[:5]
        return "; ".join(parts)


@dataclass
class _Found:
    pictures: list[tuple[Path, str]] = field(default_factory=list)  # (file, where)
    videos: list[tuple[Path, str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    drawn: bool = False


class _Reader:
    def __init__(self, run_tool: RunTool, work: Path, check: Callable[[], None]) -> None:
        self.run_tool = run_tool
        self.work = work
        self.check = check
        self.found = _Found()
        self._n = 0

    def _dir(self, stem: str) -> Path:
        self._n += 1
        return tool_dir(self.work / f"{stem}-{self._n:03d}")

    # -- PDF ------------------------------------------------------------------------------------

    def pdf(self, pdf: Path, where: str, depth: int) -> None:
        self.check()
        cp = self.run_tool(
            ["pdfimages", "-list", str(pdf)], timeout=1800, extra_ro=[str(pdf.parent)]
        )
        if cp.returncode != 0:
            self.found.problems.append(f"{where}: pdfimages could not list its pictures")
            return
        count, pixels = _count_listed(cp.stdout or "")
        total = len(self.found.pictures) + count
        if total > MAX_PICTURES:
            self.found.problems.append(f"more than {MAX_PICTURES} pictures inside")
            return
        if pixels > MAX_PIXELS:
            self.found.problems.append(f"{where}: its pictures exceed {MAX_PIXELS:,} pixels")
            return
        if count:
            out = self._dir("pdfimages")
            cp = self.run_tool(
                ["pdfimages", "-png", "-j", "-p", str(pdf), str(out / "img")],
                timeout=3600,
                extra_ro=[str(pdf.parent)],
            )
            files = sorted(p for p in out.iterdir() if p.is_file())
            if cp.returncode != 0 or len(files) < count:
                self.found.problems.append(
                    f"{where}: pdfimages wrote {len(files)} of {count} pictures"
                )
            for f in files:
                page = f.stem.split("-")[1].lstrip("0") if f.stem.count("-") >= 2 else "?"
                self.found.pictures.append((f, f"{where}, page {page or '0'}"))
        att = self._dir("pdfdetach")
        cp = self.run_tool(
            ["pdfdetach", "-saveall", "-o", str(att), str(pdf)],
            timeout=1800,
            extra_ro=[str(pdf.parent)],
        )
        if cp.returncode != 0:
            self.found.problems.append(f"{where}: pdfdetach could not read its attached files")
            return
        for i, f in enumerate(sorted(p for p in att.iterdir() if p.is_file()), 1):
            self.parts(f, f"{where} > attached file {i}", depth + 1)

    # -- everything else ------------------------------------------------------------------------

    def parts(self, doc: Path, where: str, depth: int) -> dict[str, Any]:
        self.check()
        out = self._dir("parts")
        if _head(doc, 1024).find(b"%PDF-") != -1:
            if depth > MAX_NESTED:
                self.found.problems.append(f"{where}: a PDF nested too deep to be read")
            else:
                self.pdf(doc, where, depth)
            return {}
        cp = self.run_tool(
            [sys.executable, "-I", str(SCRIPT), str(doc), str(out)],
            timeout=3600,
            extra_ro=[str(SCRIPT.parent), str(doc.parent)],
        )
        try:
            info = json.loads(cp.stdout or "") if cp.returncode == 0 else None
        except ValueError:
            info = None
        if not isinstance(info, dict):
            self.found.problems.append(f"{where}: its parts could not be read")
            return {}
        if info.get("error"):
            self.found.problems.append(f"{where}: {info['error']}"[:300])
        for u in info.get("unopened") or []:
            self.found.problems.append(f"{_at(where, u.get('where'))}: {u.get('why')}"[:300])
        self._take(info, out, where, depth)
        return info

    def _take(self, info: dict[str, Any], out: Path, where: str, depth: int) -> None:
        """Sort the parts ``docparts.py`` wrote: screen, read one level further, or refuse."""
        for part in info.get("parts") or []:
            f = out / str(part.get("file", ""))
            if f.parent != out or not f.is_file():
                continue
            here = _at(where, part.get("where"))
            kind = part.get("kind")
            if kind == "image":
                self.found.pictures.append((f, here))
            elif kind == "av":
                self.found.videos.append((f, here))
            elif depth >= MAX_NESTED:
                self.found.problems.append(f"{here}: a document nested too deep to be read")
            elif kind == "pdf":
                self.pdf(f, here, depth + 1)
            elif kind == "office":
                self.draw(f, here, depth + 1)

    def draw(self, doc: Path, where: str, depth: int) -> None:
        """LibreOffice draws the document to PDF; that PDF's pictures are screened."""
        self.check()
        work = self._dir("soffice")
        try:
            pdf = aidocs.soffice_pdf(self.run_tool, doc, work)
            if pdf is None:
                self.found.problems.append(f"{where}: LibreOffice could not draw it")
                return
            self.found.drawn = True
            self.pdf(pdf, where, depth)
        finally:
            shutil.rmtree(work / "soffice-profile", ignore_errors=True)


def _n(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _head(path: Path, n: int) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(n)


def _at(where: str, sub: Any) -> str:
    sub = str(sub or "")
    return f"{where} > {sub}" if sub else where


def _count_listed(text: str) -> tuple[int, int]:
    """Pictures and pixels from ``pdfimages -list`` (two header lines, then one per picture)."""
    count = pixels = 0
    for line in text.splitlines()[2:]:
        cols = line.split()
        if len(cols) < 5 or not cols[0].isdigit():
            continue
        count += 1
        try:
            pixels += int(cols[3]) * int(cols[4])
        except ValueError:
            continue
    return count, pixels


def screen_document(
    doc: Path,
    sha256: str,
    run_tool: RunTool,
    workdir: Path,
    thresholds: cfgmod.Thresholds | None = None,
    *,
    check: Callable[[], None] = lambda: None,
    backend: str | None = None,
) -> DocScreen:
    """Screen every picture and video inside ``doc`` (see the module docstring)."""
    thr = thresholds or cfgmod.load_thresholds()
    work = tool_dir(workdir / f"inside-{sha256[:16]}")
    reader = _Reader(run_tool, work, check)
    try:
        info = reader.parts(doc, "the document", 0)
        ext = doc.suffix.lower()
        is_zip = _head(doc, 4) == b"PK\x03\x04"
        if ext in OFFICE and (not is_zip or int(info.get("vector") or 0)):
            reader.draw(doc, "the document as drawn", 0)
        found = reader.found
        if len(found.videos) > MAX_VIDEOS:
            found.problems.append(f"more than {MAX_VIDEOS} videos inside")
            found.videos = []
        return _screen(doc, sha256, found, thr, run_tool, work, check, backend)
    except (proc.ToolError, OSError) as exc:
        return DocScreen(_error(doc, sha256, thr, f"{type(exc).__name__}: {exc}"[:300]))
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _screen(  # noqa: PLR0917
    doc: Path,
    sha256: str,
    found: _Found,
    thr: cfgmod.Thresholds,
    run_tool: RunTool,
    work: Path,
    check: Callable[[], None],
    backend: str | None,
) -> DocScreen:
    out = DocScreen(None, drawn=found.drawn, problems=list(found.problems))
    if not found.pictures and not found.videos and not found.problems:
        return out
    results: list[tuple[ScreenResult, str]] = []
    if found.pictures:
        check()
        first: dict[str, tuple[Path, str]] = {}
        digests: list[str] = []
        for f, where in found.pictures:
            digest = hashlib.sha256(f.read_bytes()).hexdigest()
            digests.append(digest)
            first.setdefault(digest, (f, where))
        out.pictures, out.distinct = len(digests), len(first)
        try:
            scored = screen_paths(
                [f for f, _w in first.values()],
                None,
                thr,
                backend=backend,
                run_tool=run_tool,
                workdir=work / "screen",
                known_sha256={str(f.resolve()): d for d, (f, _w) in first.items()},
            )
            results += [(r, w) for r, (_f, w) in zip(scored, first.values(), strict=True)]
        except (ScreenError, cfgmod.ConfigError, proc.ToolError) as exc:
            out.problems.append(f"the pictures could not be screened: {exc}"[:300])
    for f, where in found.videos:
        check()
        probe = aivideo.probe_video(f, run_tool)
        if probe.error:
            out.problems.append(f"{where}: {probe.error}"[:300])
            continue
        if not probe.video_streams and not probe.attached_pics:
            continue  # sound only: nothing to screen
        out.videos += 1
        try:
            digest = hashing.sha256_file(f)
            vs = aivideo.screen_video(f, digest, run_tool, work, thr, backend=backend, probed=probe)
            results.append((vs.result, f"{where} ({vs.note()})"))
        except (ScreenError, cfgmod.ConfigError, proc.ToolError) as exc:
            out.problems.append(f"{where}: the video could not be screened: {exc}"[:300])
    out.result = combine(doc, sha256, results, out.problems, thr)
    out.flagged_where = [w for r, w in results if r.flagged]
    return out


def _error(doc: Path, sha256: str, thr: cfgmod.Thresholds, why: str) -> ScreenResult:
    return ScreenResult(
        str(doc), sha256, "error", error=f"not fully screened: {why}", thresholds_sha256=thr.sha256
    )


def combine(
    doc: Path,
    sha256: str,
    results: list[tuple[ScreenResult, str]],
    problems: list[str],
    thr: cfgmod.Thresholds,
) -> ScreenResult:
    """One result for the document: any flag flags it; any error or problem keeps it from
    clearing; otherwise cleared, with the highest score of each kind."""
    nudity = 0.0
    labels: dict[str, float] = {}
    detections: dict[str, float] = {}
    categories: set[str] = set()
    reasons: list[str] = []
    errors = [w for r, w in results if r.verdict == "error"]
    scored = [r for r, _w in results if r.verdict != "error"]
    for r, where in results:
        if r.verdict == "error":
            continue
        nudity = max(nudity, r.nudity_score or 0.0)
        for k, v in r.label_scores.items():
            labels[k] = max(labels.get(k, 0.0), v)
        for k, v in r.detections.items():
            detections[k] = max(detections.get(k, 0.0), v)
        if r.flagged:
            categories.update(c for c in r.category.split("+") if c)
            reasons += [f"{where}: {x}" for x in r.reasons]
    if categories:
        verdict = "flagged"
        category = "+".join(c for c in ("sexual", "violent") if c in categories)
    elif errors or problems:
        verdict, category = "error", ""
        reasons = (
            [f"{len(errors)} of {len(results)} pictures or videos inside could not be screened"]
            if errors
            else []
        )
        reasons += problems
        reasons = [f"not fully screened: {'; '.join(reasons)}"[:500]]
    else:
        verdict, category = "cleared", ""
    first = scored[0] if scored else None
    return ScreenResult(
        path=str(doc),
        sha256=sha256,
        verdict=verdict,
        category=category,
        nudity_score=nudity if scored else None,
        label_scores=labels,
        reasons=reasons,
        backend=first.backend if first else "",
        model_ids=dict(first.model_ids) if first else {},
        model_sha256=dict(first.model_sha256) if first else {},
        label_prompts_sha256=label_prompts_sha256(thr),
        thresholds_sha256=thr.sha256,
        error="; ".join(reasons) if verdict == "error" else "",
        detections=detections,
    )
