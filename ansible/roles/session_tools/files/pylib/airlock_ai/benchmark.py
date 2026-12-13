"""ai-benchmark: measure the staged model tiers on this PC (task 4H.12).

For every tier whose model files are staged and that this PC can run, it loads the model through
the normal sandboxed server (``llama-server.socket``, 127.0.0.1 only) and records how long the
model took to load, where its layers went and how fast it writes. A tier that fits the GPU runs
wholly on it; tier0 runs on the CPU; a staged tier too big for the card runs split between the
card and system memory (``-ngl auto``, llama.cpp fits the layers), marked for the "ask the
database" window only, where a few slow answers are acceptable.

With ``--images DIR`` it also describes every picture in DIR with each tier, using the image
prompt in force, and counts the answers, refusals and empty replies, the time per picture and
the sentences per answer. With an ``expected.csv`` (``file,words``: words separated by ``;``),
an answer that contains one of a picture's words counts as a hit. The pictures are supplied by a
person on the PC and never come from, or go to, the repository (hard rule 5).

The tier for each run is set with ``ai-tier-override.json`` in the state folder (written as
root). It expires after ``OVERRIDE_HOURS``, ``ai-probe --write`` removes it at boot, and this
command removes it when it ends, so normal sessions go back to the tier chosen at boot.

Writes to ``<OUTPUT>/benchmarks/<UTC>/``: ``summary.json`` (per model hash: counts, times,
capacities; no file names, descriptions or device names, so it can be kept with the method) and
``details.jsonl`` (each answer, labelled AI-generated, with model and prompt SHA-256; it stays on
OUTPUT). Event ``ai_benchmark`` in the session log.

Exit status: 0 every run loaded and answered; 1 a run failed; 2 no tier to run or bad usage.
Test: tests/unit/test_ai_benchmark.py
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import datetime as dt
import json
import os
import re
import statistics
import sys
import time
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from airlock_ai import config as cfgmod
from airlock_ai import describe, llm, probe, selftest, serve
from airlock_common import hashing, jsonio, paths, proc, sessionlog, timeutil

TOOL = "ai-benchmark"
OVERRIDE_HOURS = 6
IMAGE_SUFFIXES = frozenset({".jpg", ".jpeg", ".png", ".webp", ".bmp", ".gif", ".tif", ".tiff"})
AI_LABEL = "AI-generated description (benchmark); not evidence"
_SENTENCE_END = re.compile(r"[.!?]+(?=\s|$)")
EXPECTED_NAME = "expected.csv"


class BenchmarkError(RuntimeError):
    """The benchmark cannot start (no tier, bad folder or expected list)."""


@dataclass
class Run:
    tier: str
    mode: str  # gpu | cpu | split
    n_gpu_layers: int  # 99 all, 0 none, -1 as many as fit
    model_id: str
    models: list[dict[str, Any]]

    @property
    def use(self) -> str:
        return "chat window only" if self.mode == "split" else "all AI work"


@dataclass
class RunResult:
    run: Run
    ok: bool = False
    why: str = ""
    load_s: float | None = None
    tokens_per_second: float | None = None
    layers_offloaded: int | None = None
    layers_total: int | None = None
    gpu_memory_mib: float = 0.0
    model_sha256: str = ""
    mmproj_sha256: str = ""
    prompt_id: str = ""
    prompt_sha256: str = ""
    images: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------------------------
# what to run
# ---------------------------------------------------------------------------------------------


def plan_runs(choice: probe.TierChoice, cfg: dict[str, Any], *, split: bool = True) -> list[Run]:
    """The runs this PC can do, lowest tier first: whole on the GPU, CPU, or split."""
    tiers = cfg["tiers"]
    on_image = [
        t for t in probe.TIER_ORDER if t in set(cfg.get("tiers_on_image", probe.TIER_ORDER))
    ]
    usable = choice.device.usable_bytes / probe.GIB + probe.TOLERANCE_GIB if choice.device else 0.0
    runs: list[Run] = []
    for t in on_image:
        models = probe._models_for(cfg, t)
        if not models or probe._missing(models):
            continue
        spec = tiers.get(t, {})
        model_id = str(spec.get("model_id", ""))
        if spec.get("cpu_ok"):
            runs.append(Run(t, "cpu", 0, model_id, models))
        elif choice.device is None:
            continue
        elif usable >= float(spec.get("min_vram_gib", 0) or 0):
            runs.append(Run(t, "gpu", 99, model_id, models))
        elif split:
            runs.append(Run(t, "split", -1, model_id, models))
    return runs


def override_doc(choice: probe.TierChoice, run: Run, now: dt.datetime) -> dict[str, Any]:
    doc = choice.to_dict()
    doc.update(
        tier=run.tier,
        backend="cpu" if run.n_gpu_layers == 0 else "vulkan",
        n_gpu_layers=run.n_gpu_layers,
        model_id=run.model_id,
        models=run.models,
        reason=f"{TOOL}: {run.mode} run",
        set_by=TOOL,
        expires_utc=timeutil.iso(now + dt.timedelta(hours=OVERRIDE_HOURS), micro=False),
    )
    if run.n_gpu_layers == 0:
        doc["vulkan_device_index"] = None
    return doc


# ---------------------------------------------------------------------------------------------
# root actions (the override lives in the root-owned state folder)
# ---------------------------------------------------------------------------------------------


def _as_root(argv: Sequence[str], input_text: str | None = None) -> None:
    cmd = list(argv) if os.geteuid() == 0 else ["sudo", "-n", *argv]
    res = proc.run(cmd, check=False, timeout=60, input_text=input_text)
    if res.returncode != 0:
        last = (res.stderr.strip().splitlines() or ["failed"])[-1]
        raise BenchmarkError(f"{' '.join(argv[:2])}: {last}")


def write_override(doc: dict[str, Any]) -> None:
    path = cfgmod.tier_override_path()
    if os.geteuid() == 0:
        jsonio.dump_json(path, doc)
        path.chmod(0o644)  # read by the llama-server service user
        return
    _as_root(["install", "-m", "0644", "/dev/stdin", str(path)], input_text=jsonio.dumps(doc))


def remove_override() -> None:
    if os.geteuid() == 0:
        probe.clear_override()
    else:
        _as_root(["rm", "-f", str(cfgmod.tier_override_path())])


def stop_server(client: llm.LlamaClient) -> None:
    """Stop a running model server, so the next start reads the override."""
    with contextlib.suppress(llm.LlmError, proc.ToolError):
        server = llm.LlamaServer(client)
        for unit in (llm.SOCKET_UNIT, *llm.SERVICE_UNITS):
            server._systemctl("stop", unit)


# ---------------------------------------------------------------------------------------------
# pictures
# ---------------------------------------------------------------------------------------------


def find_images(folder: Path) -> list[Path]:
    if not folder.is_dir():
        raise BenchmarkError(f"{folder} is not a folder")
    found = sorted(
        p for p in folder.rglob("*") if p.is_file() and p.suffix.lower() in IMAGE_SUFFIXES
    )
    if not found:
        raise BenchmarkError(f"{folder} holds no pictures ({', '.join(sorted(IMAGE_SUFFIXES))})")
    return found


def load_expected(path: Path | None, folder: Path) -> dict[str, list[str]]:
    """``file,words`` rows (file relative to the folder; words split on ``;``), lower case."""
    if path is None:
        return {}
    try:
        with path.open(encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
    except (OSError, UnicodeDecodeError, csv.Error) as exc:
        raise BenchmarkError(f"cannot read {path}: {exc}") from exc
    out: dict[str, list[str]] = {}
    for n, row in enumerate(rows, start=2):
        name, words = (row.get("file") or "").strip(), (row.get("words") or "").strip()
        if not name or not words:
            raise BenchmarkError(f"{path} line {n}: needs a file and at least one word")
        if not (folder / name).is_file():
            raise BenchmarkError(f"{path} line {n}: {name} is not in {folder}")
        out[name] = [w.strip().lower() for w in words.split(";") if w.strip()]
    return out


def sentences(text: str) -> int:
    text = text.strip()
    if not text:
        return 0
    return len(_SENTENCE_END.findall(text)) + (0 if _SENTENCE_END.search(text[-1:]) else 1)


def hit(text: str, words: Sequence[str]) -> bool:
    low = text.lower()
    return any(re.search(rf"\b{re.escape(w)}\b", low) for w in words)


# ---------------------------------------------------------------------------------------------
# one run
# ---------------------------------------------------------------------------------------------


def measure(  # noqa: PLR0917 - the run, its server and its inputs
    run: Run,
    client: llm.LlamaClient,
    cfg: dict[str, Any],
    images: Sequence[Path],
    folder: Path | None,
    expected: dict[str, list[str]],
    *,
    wait_s: float,
    clock: Callable[[], float] = time.monotonic,
) -> RunResult:
    """Load ``run``'s model (the override must already be written) and measure it."""
    res = RunResult(run)
    start = clock()
    try:
        with llm.LlamaServer(client, wait_s=wait_s) as c:
            res.load_s = round(clock() - start, 1)
            text, timings = c.complete(
                selftest.PROMPT, seed=selftest.SEED, max_tokens=selftest.MAX_TOKENS
            )
            eff = jsonio.load_json(llm.run_dir() / "effective.json")
            eff = eff if isinstance(eff, dict) else {}
            if eff.get("tier") != run.tier or eff.get("fallback_reason"):
                res.why = (
                    f"the server ran {eff.get('tier') or 'an unknown tier'}, not {run.tier}"
                    + (f" ({eff['fallback_reason']})" if eff.get("fallback_reason") else "")
                )
                return res
            if not selftest.counted(text):  # task 4I.5: a fast wrong answer is no result
                res.why = f"the model's answer was wrong or unreadable ({text.strip()[:40]!r})"
                return res
            place = eff.get("placement") or {}
            res.layers_offloaded = place.get("layers_offloaded")
            res.layers_total = place.get("layers_total")
            res.gpu_memory_mib = round(serve.used_device(place)[1], 1)
            res.model_sha256 = str(eff.get("model_sha256") or "")
            res.mmproj_sha256 = str(eff.get("mmproj_sha256") or "")
            speed = timings.get("predicted_per_second")
            res.tokens_per_second = round(float(speed), 1) if speed else None
            if not text.strip():
                res.why = "no answer to the speed prompt"
                return res
            if run.mode == "gpu" and res.layers_offloaded != res.layers_total:
                res.why = f"only {res.layers_offloaded}/{res.layers_total} layers on the GPU"
                return res
            if images:
                d = describe.Describer(c, ai_config=cfg, tier=run.tier)
                p = d.prompt("describe_image")
                res.prompt_id, res.prompt_sha256 = p.prompt_id, p.sha256
                for img in images:
                    res.images.append(_one_image(d, img, folder, expected, clock))
    except (llm.LlmError, OSError, ValueError) as exc:
        res.why = str(exc)
        return res
    res.ok = True
    return res


def _one_image(
    d: describe.Describer,
    img: Path,
    folder: Path | None,
    expected: dict[str, list[str]],
    clock: Callable[[], float],
) -> dict[str, Any]:
    sha = hashing.sha256_file(img)
    rel = str(img.relative_to(folder)) if folder else img.name
    t0 = clock()
    try:
        r = d.image(img, sha)
        status = "declined" if r.status == "model_declined" else "answered"
        if status == "declined" and r.detail == "empty reply":
            status = "empty"
        text, why = r.description, ""
    except llm.LlmError as exc:
        status, text, why = "error", "", str(exc)
    row: dict[str, Any] = {
        "file": rel,
        "sha256": sha,
        "status": status,
        "seconds": round(clock() - t0, 2),
        "sentences": sentences(text),
        "description": text,
        "ai_generated": True,
        "label": AI_LABEL,
        "model_sha256": d.info.model_sha256,
        "prompt_sha256": d.prompt("describe_image").sha256,
    }
    if why:
        row["error"] = why
    if rel in expected:
        row["expected_hit"] = hit(text, expected[rel])
    return row


# ---------------------------------------------------------------------------------------------
# results
# ---------------------------------------------------------------------------------------------


def _p95(values: Sequence[float]) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, round(0.95 * (len(ordered) - 1)))]


def summary(results: Sequence[RunResult], choice: probe.TierChoice) -> dict[str, Any]:
    """Counts and times per model hash; no file names, descriptions or device names."""
    runs = []
    for r in results:
        imgs = r.images
        secs = [i["seconds"] for i in imgs if i["status"] != "error"]
        checked = [i for i in imgs if "expected_hit" in i]
        runs.append(
            {
                "tier": r.run.tier,
                "mode": r.run.mode,
                "use": r.run.use,
                "model_id": r.run.model_id,
                "model_sha256": r.model_sha256,
                "mmproj_sha256": r.mmproj_sha256,
                "prompt_id": r.prompt_id,
                "prompt_sha256": r.prompt_sha256,
                "ok": r.ok,
                "why": r.why,
                "load_seconds": r.load_s,
                "tokens_per_second": r.tokens_per_second,
                "layers_offloaded": r.layers_offloaded,
                "layers_total": r.layers_total,
                "gpu_memory_mib": r.gpu_memory_mib,
                "images": {
                    "count": len(imgs),
                    **{
                        s: sum(i["status"] == s for i in imgs)
                        for s in ("answered", "declined", "empty", "error")
                    },
                    "seconds_mean": round(statistics.fmean(secs), 2) if secs else None,
                    "seconds_p95": _p95(secs),
                    "sentences_max": max((i["sentences"] for i in imgs), default=None),
                    "over_two_sentences": sum(i["sentences"] > 2 for i in imgs),
                    "expected_checked": len(checked),
                    "expected_hits": sum(bool(i["expected_hit"]) for i in checked),
                },
            }
        )
    dev = choice.device
    return {
        "schema": 1,
        "tool": TOOL,
        "utc": timeutil.iso(micro=False),
        "pc": {
            "gpu_usable_gib": round(dev.usable_bytes / probe.GIB, 2) if dev else 0,
            "gpu_type": dev.device_type if dev else "",
            "memory_gib": round(choice.memtotal_bytes / probe.GIB, 1),
        },
        "runs": runs,
    }


def write_results(out_dir: Path, results: Sequence[RunResult], summ: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonio.dump_json(out_dir / "summary.json", summ)
    with (out_dir / "details.jsonl").open("w", encoding="utf-8") as fh:
        for r in results:
            for row in r.images:
                fh.write(
                    json.dumps({"tier": r.run.tier, "mode": r.run.mode, **row}, sort_keys=True)
                )
                fh.write("\n")


def table(summ: dict[str, Any]) -> Iterator[str]:
    yield f"{'tier':6} {'mode':6} {'load s':>7} {'tok/s':>6} {'layers':>7}  pictures"
    for r in summ["runs"]:
        layers = (
            f"{r['layers_offloaded']}/{r['layers_total']}" if r["layers_total"] is not None else "-"
        )
        im = r["images"]
        pics = (
            f"{im['answered']} answered, {im['declined']} declined, {im['empty']} empty"
            + (
                f", {im['expected_hits']}/{im['expected_checked']} hits"
                if im["expected_checked"]
                else ""
            )
            + (f", {im['seconds_mean']} s each" if im["seconds_mean"] is not None else "")
            if im["count"]
            else "-"
        )
        line = f"{r['tier']:6} {r['mode']:6} {r['load_seconds'] or '-':>7} "
        line += f"{r['tokens_per_second'] or '-':>6} {layers:>7}  {pics}"
        if not r["ok"]:
            line += f"  FAILED: {r['why']}"
        yield line


# ---------------------------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog=TOOL,
        description="Measure every staged model tier this PC can run: load time, speed, where "
        "the layers went; with --images, answers and refusals on your own pictures.",
    )
    ap.add_argument("--images", type=Path, help="a folder of pictures to describe with each tier")
    ap.add_argument(
        "--expected", type=Path, help=f"file,words list for --images (default DIR/{EXPECTED_NAME})"
    )
    ap.add_argument("--tiers", help="only these tiers, for example tier1,tier2")
    ap.add_argument("--no-split", action="store_true", help="skip tiers too big for the card")
    ap.add_argument("--out", type=Path, help="results folder (default OUTPUT/benchmarks/<UTC>)")
    ap.add_argument("--wait", type=float, default=900.0, help="seconds to wait for each model")
    ap.add_argument("--json", action="store_true", help="print the summary as JSON")
    args = ap.parse_args(argv)
    try:
        cfg = cfgmod.load_ai_config()
        choice = probe.choose_tier(config=cfg)
        runs = plan_runs(choice, cfg, split=not args.no_split)
        if args.tiers:
            want = {t.strip() for t in args.tiers.split(",") if t.strip()}
            runs = [r for r in runs if r.tier in want]
        if not runs:
            raise BenchmarkError("no staged tier can run on this PC")
        images, expected = [], {}
        if args.images:
            images = find_images(args.images)
            exp = args.expected or (args.images / EXPECTED_NAME)
            expected = load_expected(exp if exp.is_file() or args.expected else None, args.images)
    except (cfgmod.ConfigError, BenchmarkError) as exc:
        print(f"{TOOL}: {exc}.", file=sys.stderr)
        return 2
    out_dir = args.out or paths.output_dir() / "benchmarks" / timeutil.compact()
    client = llm.LlamaClient(timeout=args.wait)
    results: list[RunResult] = []
    try:
        for run in runs:
            print(f"{run.tier} ({run.mode}, {run.use}): loading ...", flush=True)
            stop_server(client)
            write_override(override_doc(choice, run, timeutil.utcnow()))
            results.append(
                measure(run, client, cfg, images, args.images, expected, wait_s=args.wait)
            )
    except BenchmarkError as exc:
        print(f"{TOOL}: {exc}.", file=sys.stderr)
        return 1
    finally:
        stop_server(client)
        with contextlib.suppress(BenchmarkError):
            remove_override()
    summ = summary(results, choice)
    write_results(out_dir, results, summ)
    with contextlib.suppress(OSError):
        sessionlog.log_event(
            TOOL, "ai_benchmark", runs=len(results), ok=all(r.ok for r in results),
            images=len(images), results=str(out_dir),
        )  # fmt: skip
    if args.json:
        print(jsonio.dumps(summ))
    else:
        print("\n".join(table(summ)))
        print(f"Results: {out_dir} (summary.json has no file names; details.jsonl stays here)")
    return 0 if all(r.ok for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
