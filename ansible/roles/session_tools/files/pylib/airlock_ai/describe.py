"""``evidence-describe``: descriptions of screened files by the local model (task 4B.8).

Images and videos are sent only when ``evidence-screen`` cleared them or flagged them as
anything but sexual (decision log 2026-11-21), matched by SHA-256 (the file is hashed again
here, so a file changed after screening is refused). Files flagged as sexual, and files that
could not be screened, are never sent; they get a ``not_cleared`` row. Requests go to
``llama-server`` on 127.0.0.1 with a fixed prompt file, temperature 0, and a fixed seed. A
refusal or an empty reply is written as ``model_declined``; no file is ever dropped from the
output.

Output columns: path, sha256, kind, status, description, model_id, model_sha256,
mmproj_sha256, prompt_id, prompt_sha256, tier, seed, label, detail. Every description is
labelled "AI-generated" and is triage, never evidence.

Documents (text summary, OCR of scanned pages), audio (transcript summary), and video (native
video input through ``llama-mtmd-cli``) use the same provenance columns; see
``airlock_ai.documents``, ``airlock_ai.audio``, and ``airlock_ai.video``.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import hashlib
import json
import os
import re
import sys
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from airlock_ai import AI_LABEL, datablock, llm
from airlock_ai import config as cfgmod
from airlock_common import hashing, proc, sessionlog

TOOL = "evidence-describe"
CSV_COLUMNS: tuple[str, ...] = (
    "path",
    "sha256",
    "kind",
    "status",
    "description",
    "model_id",
    "model_sha256",
    "mmproj_sha256",
    "prompt_id",
    "prompt_sha256",
    "tier",
    "seed",
    "label",
    "detail",
)
# described: model text present; model_declined: refusal or empty reply; not_cleared: not sent
# because screening did not clear it; error: could not be processed.
STATUSES = ("described", "model_declined", "description_withheld", "not_cleared", "error")
FLAGGED_PROMPT = "describe_flagged"
FLAGGED_RULES = "describe_flagged_rules.json"
_SENTENCE_END = re.compile(r"[.!?]+(?=\s|$)")
# Any number given as an age, whatever the rules file lists: "20-year-old", "20 yrs", "20yo".
_AGE_NUMBER = re.compile(r"\d+\s*-?\s*(?:years?|yrs?|y\.?o\.?|y/o)(?!\w)", re.I)


class FlaggedRules:
    """The output check for descriptions of pictures flagged as sexual (tasks 4H.15, 4M.6).

    Loaded from ``prompts/describe_flagged_rules.json``; its SHA-256 goes with every such
    description. A rule file that cannot be read means nothing is shown (fail closed).

    The whole reply is checked for age and graphic words first: one such word anywhere and
    nothing is shown. With ``extra_sentences`` set to ``drop`` a reply that passes is then cut
    to its first ``max_sentences`` sentences; without it a longer reply is withheld. The
    character limit applies to the text that would be shown.
    """

    def __init__(self, path: Path | None = None) -> None:
        self.path = path or cfgmod.prompts_dir() / FLAGGED_RULES
        raw = self.path.read_bytes()
        doc = json.loads(raw)
        self.sha256 = hashing.sha256_bytes(raw)
        self.max_sentences = int(doc["max_sentences"])
        self.max_chars = int(doc["max_chars"])
        self.age = _word_pattern(doc["age_words"])
        self.graphic = _word_pattern(doc["graphic_words"])
        self.drop_extra = doc.get("extra_sentences", "withhold") == "drop"

    def check(self, text: str) -> tuple[str, str, str]:
        """``(shown, why, note)``: the text that may be shown, or why nothing may be.

        ``note`` says how much of the reply ``shown`` is when sentences were dropped.
        """
        t = text.strip()
        if not t:
            return "", "empty reply", ""
        if self.age.search(t) or _AGE_NUMBER.search(t):
            return "", "a word that states or suggests an age", ""
        if self.graphic.search(t):
            return "", "a graphic word", ""
        total = sentence_count(t)
        shown, note = t, ""
        if total > self.max_sentences:
            if not self.drop_extra:
                return "", f"more than {self.max_sentences} sentences", ""
            shown = first_sentences(t, self.max_sentences)
            note = f"the first {self.max_sentences} of {total} sentences shown"
        if len(shown) > self.max_chars:
            return "", f"longer than {self.max_chars} characters", ""
        return shown, "", note

    def why_withheld(self, text: str) -> str:
        """Why ``text`` may not be shown, or "" when it, or its first sentences, may be."""
        return self.check(text)[1]


def _word_pattern(words: Sequence[str]) -> re.Pattern[str]:
    parts = []
    for raw in words:
        w = str(raw).strip().lower()
        if not w:
            continue
        stem = re.escape(w.rstrip("*")).replace("\\*", r"\w*")
        parts.append(stem + (r"\w*" if w.endswith("*") else ""))
    return re.compile(r"(?<!\w)(?:" + "|".join(parts) + r")(?!\w)", re.I)


def sentence_count(text: str) -> int:
    t = text.strip()
    if not t:
        return 0
    return len(_SENTENCE_END.findall(t)) + (0 if _SENTENCE_END.search(t[-1:]) else 1)


def first_sentences(text: str, n: int) -> str:
    """``text`` up to the end of its ``n``-th sentence (all of it when it has no more)."""
    t = text.strip()
    ends = [m.end() for m in _SENTENCE_END.finditer(t)]
    return t[: ends[n - 1]] if 0 < n <= len(ends) else t


class DescribeError(RuntimeError):
    """Describing could not start (no screening results, no model server)."""


@dataclass
class DescribeResult:
    path: str
    sha256: str
    kind: str  # image | video | document | audio | page
    status: str
    description: str = ""
    model_id: str = ""
    model_sha256: str = ""
    mmproj_sha256: str = ""
    prompt_id: str = ""
    prompt_sha256: str = ""
    tier: str = ""
    seed: int = 0
    detail: str = ""
    reused_from: str = ""  # "this run" or a run ID when the answer came from a DescribeMemo
    source_record: str = ""  # task 4L.3: the file holding the whole text (a transcript)

    @property
    def ai_row(self) -> bool:
        return self.status in {"described", "model_declined"}

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


MEMO_FIELDS = ("status", "description", "model_id", "model_sha256", "mmproj_sha256", "prompt_id",
               "prompt_sha256", "tier", "seed", "detail")  # fmt: skip
MEMO_STATUSES = frozenset({"described", "model_declined", "description_withheld"})


class DescribeMemo:
    """Answers by content (task 4K.10): the same picture or text (SHA-256) sent with the same
    model and projector files, the same prompt file, the same decoding settings and, for a
    picture flagged as sexual, the same output rules, gets the same answer at temperature 0
    with a fixed seed, so it is asked once. The key is taken from the running server's own
    report of its model, never assumed. Only finished answers are kept (described, declined,
    withheld); an error is asked again."""

    def __init__(self) -> None:
        self._by: dict[tuple[str, ...], dict[str, Any]] = {}
        self.fresh: list[dict[str, Any]] = []
        self.reused: dict[str, int] = {}

    def __len__(self) -> int:
        return len(self._by)

    def add(self, entry: Mapping[str, Any], source: str) -> None:
        key = tuple(str(k) for k in entry.get("key") or [])
        if (
            len(key) != 7
            or entry.get("status") not in MEMO_STATUSES
            or len(str(entry.get("model_sha256") or "")) != 64
        ):
            return
        self._by.setdefault(key, {**entry, "source": source})

    def get(self, key: tuple[str, ...], path: str, sha: str, kind: str) -> DescribeResult | None:
        hit = self._by.get(key)
        if hit is None:
            return None
        self.reused[hit["source"]] = self.reused.get(hit["source"], 0) + 1
        fields: dict[str, Any] = {f: hit.get(f) or "" for f in MEMO_FIELDS}
        fields["seed"] = int(fields["seed"] or 0)
        return DescribeResult(path=path, sha256=sha, kind=kind, reused_from=hit["source"], **fields)

    def put(self, key: tuple[str, ...], res: DescribeResult) -> None:
        if res.status not in MEMO_STATUSES or len(res.model_sha256) != 64 or key in self._by:
            return
        entry = {"key": list(key), **{f: getattr(res, f) for f in MEMO_FIELDS}}
        self.fresh.append(entry)
        self.add(entry, "this run")

    def drain(self) -> list[dict[str, Any]]:
        out, self.fresh = self.fresh, []
        return out


@dataclass
class ProcessOutput:
    """Results of one document or audio file, plus what the module needs for its rows."""

    results: list[DescribeResult]
    extra: dict[str, Any]


def _settings_sha256(section: dict[str, Any]) -> str:
    text = json.dumps(section, sort_keys=True, default=str)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class Describer:
    """One model session: fixed prompts, greedy decoding, provenance on every answer."""

    def __init__(
        self,
        client: llm.LlamaClient,
        *,
        info: llm.ModelInfo | None = None,
        ai_config: dict[str, Any] | None = None,
        tier: str = "",
    ) -> None:
        self.client = client
        self.cfg = ai_config or cfgmod.load_ai_config()
        self.info = info or llm.model_info(client)
        self.seed = int(self.cfg["llama"].get("seed", 42))
        self.max_tokens = int(self.cfg["llama"].get("max_tokens", 384))
        self.tier = tier or self.info.tier
        self._prompts: dict[str, cfgmod.Prompt] = {}
        self.memo: DescribeMemo | None = None  # task 4K.10: set by the media modules
        # Task 4M.7: the picture token limit changes what the model sees of a picture and
        # nothing else, so only an answer about a picture is keyed on it.
        llama = dict(self.cfg["llama"])
        rest = {k: v for k, v in llama.items() if k != "image_max_tokens"}
        self._settings = _settings_sha256(rest)
        self._picture_settings = _settings_sha256(llama)

    def _key(
        self, content_sha: str, prompt_id: str, rules: str = "", *, picture: bool = False
    ) -> tuple[str, ...]:
        settings = self._picture_settings if picture else self._settings
        return (content_sha, self.info.model_sha256, self.info.mmproj_sha256 or "", prompt_id,
                self.prompt(prompt_id).sha256, settings, rules)  # fmt: skip

    @property
    def settings_sha256(self) -> str:
        return self._settings

    def recall(self, key: tuple[str, ...], path: str, sha: str, kind: str) -> DescribeResult | None:
        """An earlier answer with this key (content, model, projector, prompt, settings, rules),
        or None. A key whose content or model hash is unknown is never answered."""
        if self.memo is None or not key[0] or len(key[1] or "") != 64:
            return None
        return self.memo.get(key, path, sha, kind)

    def remember(self, key: tuple[str, ...], res: DescribeResult) -> DescribeResult:
        if self.memo is not None and key[0]:
            self.memo.put(key, res)
        return res

    def prompt(self, prompt_id: str) -> cfgmod.Prompt:
        if prompt_id not in self._prompts:
            self._prompts[prompt_id] = cfgmod.load_prompt(prompt_id)
        return self._prompts[prompt_id]

    def _result(  # noqa: PLR0917
        self, path: str, sha: str, kind: str, prompt_id: str, reply: llm.Reply, detail: str = ""
    ) -> DescribeResult:
        p = self.prompt(prompt_id)
        status = "model_declined" if reply.declined else "described"
        if reply.garbled:  # a failed answer, not a refusal (task 4I.4)
            status = "error"
            detail = detail or f"{llm.GARBLED_DETAIL}: {reply.raw_excerpt[:80]!r}"
        if reply.declined and not detail:
            detail = f"model reply: {reply.raw_excerpt!r}" if reply.raw_excerpt else "empty reply"
        return DescribeResult(
            path=path,
            sha256=sha,
            kind=kind,
            status=status,
            description="" if reply.declined or reply.garbled else reply.text,
            model_id=self.info.model_id,
            model_sha256=self.info.model_sha256,
            mmproj_sha256=self.info.mmproj_sha256,
            prompt_id=p.prompt_id,
            prompt_sha256=p.sha256,
            tier=self.tier,
            seed=self.seed,
            detail=detail,
        )

    def image(
        self, path: Path, sha: str, *, kind: str = "image", prompt_id: str = "describe_image"
    ) -> DescribeResult:
        key = self._key(sha, prompt_id, picture=True)
        hit = self.recall(key, str(path), sha, kind)
        if hit is not None:
            return hit
        reply = self.client.chat(
            self.prompt(prompt_id).text, image=path, seed=self.seed, max_tokens=self.max_tokens
        )
        return self.remember(key, self._result(str(path), sha, kind, prompt_id, reply))

    def flagged_image(self, path: Path, sha: str) -> DescribeResult:
        """A picture flagged as sexual: at most two clinical sentences, or withheld (4H.15).

        The reply is shown only as far as ``FlaggedRules`` allows (task 4M.6: its first two
        sentences when no age or graphic word is anywhere in it); otherwise the result is
        ``description_withheld`` with the reason, and the text is dropped.
        """
        try:
            rules = FlaggedRules()
        except (OSError, ValueError, KeyError, TypeError) as exc:
            return DescribeResult(
                str(path), sha, "image", "description_withheld", tier=self.tier,
                detail=f"the output check could not be loaded ({exc}); nothing is shown",
            )  # fmt: skip
        key = self._key(sha, FLAGGED_PROMPT, rules.sha256, picture=True)
        hit = self.recall(key, str(path), sha, "image")
        if hit is not None:
            return hit
        reply = self.client.chat(
            self.prompt(FLAGGED_PROMPT).text,
            image=path,
            seed=self.seed,
            max_tokens=min(self.max_tokens, 160),
        )
        res = self._result(str(path), sha, "image", FLAGGED_PROMPT, reply)
        res.detail = (res.detail + "; " if res.detail else "") + f"output rules {rules.sha256}"
        if res.status != "described":
            return self.remember(key, res)
        shown, why, note = rules.check(res.description)
        res.description = shown
        if why:
            res.status = "description_withheld"
            res.detail = f"withheld by the output check ({why}); output rules {rules.sha256}"
        elif note:
            res.detail = f"{res.detail}; {note}"
        return self.remember(key, res)

    def text(
        self, evidence_text: str, path: str, sha: str, *, kind: str, prompt_id: str, data_kind: str
    ) -> DescribeResult:
        """Summarise evidence text. The text goes only inside a delimited data block."""
        block = datablock.wrap(evidence_text, kind=data_kind)
        key = self._key(
            hashlib.sha256(block.encode("utf-8", "surrogatepass")).hexdigest(), prompt_id
        )
        hit = self.recall(key, path, sha, kind)
        if hit is not None:
            return hit
        reply = self.client.chat(
            self.prompt(prompt_id).text, text=block, seed=self.seed, max_tokens=self.max_tokens
        )
        return self.remember(key, self._result(path, sha, kind, prompt_id, reply))

    def text_or_error(
        self, evidence_text: str, path: str, sha: str, *, kind: str, prompt_id: str, data_kind: str
    ) -> DescribeResult:
        """``text``, with a model error as this file's error row, never the step's failure
        (task 4O.2: one transcript longer than the model's context failed a whole video step,
        and a failed step's rows are dropped)."""
        try:
            return self.text(
                evidence_text, path, sha, kind=kind, prompt_id=prompt_id, data_kind=data_kind
            )
        except llm.LlmError as exc:
            return DescribeResult(path, sha, kind, "error", tier=self.tier, detail=str(exc))


def _verdicts_from(screen: Any) -> dict[str, tuple[str, str]]:
    """``{sha256: (verdict, category)}``. A plain ``{sha256: verdict}`` map has no category, so
    a flagged file in it is never described."""
    from airlock_ai.screen import _caution, read_screen  # noqa: PLC0415

    if screen is None:
        return {}
    if isinstance(screen, str | os.PathLike):
        return read_screen(screen)
    if isinstance(screen, Mapping):
        return {str(k): (str(v), "") for k, v in screen.items()}
    out: dict[str, tuple[str, str]] = {}
    for r in screen:  # ScreenResult objects
        old = out.get(r.sha256)
        if old is None or _caution(r.verdict, r.category) > _caution(*old):
            out[r.sha256] = (r.verdict, r.category)
    return out


def _gate(verdicts: dict[str, tuple[str, str]], digest: str) -> str:
    """Why a picture or video may not be described, or "" when it may."""
    from airlock_ai.screen import describable  # noqa: PLC0415

    verdict, category = verdicts.get(digest, ("", ""))
    if describable(verdict, category):
        return ""
    if not verdict:
        return "not screened"
    return f"screening verdict: {verdict}" + (f" ({category})" if category else "")


def describe_paths(
    paths_in: Iterable[str | os.PathLike[str]],
    out_csv: str | os.PathLike[str] | None,
    tier: str | None = None,
    *,
    screen: Any = None,
    describer: Describer | None = None,
    client: llm.LlamaClient | None = None,
    start_server: bool = True,
) -> list[DescribeResult]:
    """Describe screened images: cleared, or flagged but not as sexual, with the image prompt;
    flagged as sexual with the clinical prompt and its output check (``flagged_image``, task
    4H.15). ``screen`` is a screen.csv path, a ``{sha256: verdict}`` map (cleared files only),
    or ``ScreenResult`` objects; without it nothing is sent and every file is ``not_cleared``.
    """
    from airlock_ai.screen import flagged_sexual  # noqa: PLC0415

    verdicts = _verdicts_from(screen)
    items: list[tuple[Path, str, bool]] = []
    results: dict[str, DescribeResult] = {}
    order: list[str] = []
    for raw in paths_in:
        p = Path(os.path.abspath(raw))
        order.append(str(p))
        try:
            digest = hashing.sha256_file(p)
        except OSError as exc:
            results[str(p)] = DescribeResult(
                str(p), "", "image", "error", detail=f"cannot read: {exc.strerror}"
            )
            continue
        why = _gate(verdicts, digest)
        if why and flagged_sexual(*verdicts.get(digest, ("", ""))):
            items.append((p, digest, True))
            continue
        if why:
            results[str(p)] = DescribeResult(
                str(p), digest, "image", "not_cleared", tier=tier or "", detail=why
            )
            continue
        items.append((p, digest, False))
    if items:
        if describer is None:
            cl = client or llm.LlamaClient()
            with llm.LlamaServer(cl, start=start_server) as live:
                d = Describer(live, tier=tier or "")
                for p, digest, flagged in items:
                    results[str(p)] = _safe(d, p, digest, flagged=flagged)
        else:
            for p, digest, flagged in items:
                results[str(p)] = _safe(describer, p, digest, flagged=flagged)
    ordered = [results[k] for k in order]
    if out_csv is not None:
        write_csv(Path(out_csv), ordered)
    return ordered


def _safe(d: Describer, p: Path, digest: str, *, flagged: bool = False) -> DescribeResult:
    try:
        return d.flagged_image(p, digest) if flagged else d.image(p, digest)
    except llm.LlmError as exc:
        return DescribeResult(str(p), digest, "image", "error", tier=d.tier, detail=str(exc))


def write_csv(path: Path, results: Sequence[DescribeResult]) -> None:
    from forensic_analyze.csvsafe import csv_cell  # noqa: PLC0415 - shared CSV safety rules

    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    with open(tmp, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh, lineterminator="\r\n")
        w.writerow(CSV_COLUMNS)
        for r in results:
            row = r.to_dict()
            row["label"] = f"{AI_LABEL} draft for triage, not evidence" if r.ai_row else ""
            row["seed"] = r.seed if r.ai_row else ""
            w.writerow([csv_cell(row.get(c, "")) for c in CSV_COLUMNS])
    tmp.replace(path)


def summarise(results: Sequence[DescribeResult]) -> dict[str, int]:
    counts = {s: 0 for s in STATUSES}
    for r in results:
        counts[r.status] = counts.get(r.status, 0) + 1
    counts["total"] = len(results)
    return counts


# ---------------------------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------------------------


def _kind(path: Path) -> str:
    from airlock_ai import audio, documents, video  # noqa: PLC0415
    from airlock_ai.screen import IMAGE_EXTENSIONS  # noqa: PLC0415

    ext = path.suffix.lower()
    if ext in IMAGE_EXTENSIONS:
        return "image"
    if ext in video.VIDEO_EXTENSIONS:
        return "video"
    if ext in audio.AUDIO_EXTENSIONS:
        return "audio"
    if ext in documents.DOCUMENT_EXTENSIONS:
        return "document"
    return ""


def main(argv: list[str] | None = None) -> int:  # noqa: PLR0915 - one flat CLI flow
    from airlock_ai import audio, documents, video  # noqa: PLC0415
    from airlock_ai.tools import gpu_render_nodes, sandbox_runner  # noqa: PLC0415

    ap = argparse.ArgumentParser(
        prog=TOOL,
        description=(
            "Describe files with the local model. Images and videos must have been screened by "
            "evidence-screen first; pictures it flagged as sexual get a clinical, category-level "
            "description only (at most two sentences, no age). Output is AI-generated triage, "
            "never evidence."
        ),
    )
    ap.add_argument("inputs", nargs="+", help="files to describe")
    ap.add_argument("-o", "--output", required=True, help="where to write describe.csv")
    ap.add_argument(
        "--screen-csv", help="screen.csv from evidence-screen (needed for images and videos)"
    )
    ap.add_argument(
        "--no-start",
        action="store_true",
        help="do not start the model server; fail if it is not running",
    )
    args = ap.parse_args(argv)
    files = [Path(os.path.abspath(p)) for p in args.inputs]
    missing = [str(p) for p in files if not p.is_file()]
    if missing:
        print(f"evidence-describe: not a file: {missing[0]}. Check the path.", file=sys.stderr)
        return 2
    visual = [p for p in files if _kind(p) in {"image", "video"}]
    if visual and not args.screen_csv:
        print(
            "evidence-describe: images and videos need --screen-csv from evidence-screen. "
            "Run evidence-screen first.",
            file=sys.stderr,
        )
        return 2
    try:
        verdicts = _verdicts_from(args.screen_csv) if args.screen_csv else {}
    except OSError as exc:
        print(
            f"evidence-describe: cannot read {args.screen_csv} ({exc.strerror}).", file=sys.stderr
        )
        return 2
    results: list[DescribeResult] = []
    try:
        cfg = cfgmod.load_ai_config()
        client = llm.LlamaClient()
        with (
            tempfile.TemporaryDirectory(prefix="airlock-describe-") as tmp,
            llm.LlamaServer(client, start=not args.no_start) as live,
        ):
            work = Path(tmp)
            run_tool = sandbox_runner(work)
            d = Describer(live, ai_config=cfg)
            for p in files:
                kind = _kind(p)
                digest = hashing.sha256_file(p)
                why = _gate(verdicts, digest) if kind in {"image", "video"} else ""
                if why:
                    results.append(
                        DescribeResult(str(p), digest, kind, "not_cleared", tier=d.tier, detail=why)
                    )
                    continue
                try:
                    if kind == "image":
                        results.append(d.image(p, digest))
                    elif kind == "video":
                        gpu_tool = sandbox_runner(work, devices=gpu_render_nodes())
                        results.append(video.describe_video(p, digest, gpu_tool, d, work))
                    elif kind == "document":
                        results += documents.process(p, digest, run_tool, d, work).results
                    elif kind == "audio":
                        results += audio.process(p, digest, run_tool, d, work).results
                    else:
                        results.append(
                            DescribeResult(
                                str(p),
                                digest,
                                "",
                                "error",
                                detail="not an image, video, audio, or document file",
                            )
                        )
                except (llm.LlmError, proc.ToolError, OSError) as exc:
                    results.append(
                        DescribeResult(str(p), digest, kind, "error", tier=d.tier, detail=str(exc))
                    )
    except (llm.LlmError, cfgmod.ConfigError, proc.ToolError) as exc:
        print(
            f"evidence-describe: {exc}. Check that a model tier is staged (ai-probe).",
            file=sys.stderr,
        )
        return 1
    out = Path(args.output)
    write_csv(out, results)
    counts = summarise(results)
    with contextlib.suppress(OSError):
        sessionlog.log_event(TOOL, "describe_done", csv=str(out), **counts)
    print(
        f"{counts['described']} described, {counts['model_declined']} declined by the model, "
        f"{counts['not_cleared']} not sent (flagged as sexual or not screened), "
        f"{counts['error']} errors. "
        f"Results ({AI_LABEL}, triage only): {out}"
    )
    return 0 if counts["error"] == 0 else 4


if __name__ == "__main__":
    raise SystemExit(main())
