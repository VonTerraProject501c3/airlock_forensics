"""ai-selftest: check the local model on this PC in one step (tasks 4B.13, 4B.10, 4I.5).

Starts the model server the way ``evidence-describe`` does (``llama-server.socket``: sandboxed,
127.0.0.1 only), gives the chosen tier's model one short neutral prompt (no evidence is read), and
prints one verdict line: the device that ran the model, how many layers were on it, and the
generation speed. The launcher reads where the model went from llama-server's own log
(``placement`` in ``effective.json``, see ``airlock_ai.serve``). Details go to the session log
(event ``ai_selftest``) and, with ``--json``, to stdout. A server it started is stopped again.
It needs no root: ``effective.json`` is readable by all.

Fail closed: a GPU tier whose placement was not reported, that fell back (to the CPU or another
GPU), that ran on another GPU than the one ai-probe chose, or that put only some layers on the
GPU is a failure, never a pass. So is an answer that is not the numbers 1 to 40 in order: a
model on a faulty GPU path answers, but with symbols (seen 2026-11-29), and "it answered" is not
"it works".

Exit status: 0 the model counted correctly where the probe meant it to run (all layers on the
chosen GPU for a GPU tier, the CPU for tier0); 1 it did not, or the server failed; 2 no tier or a
bad config.
"""

from __future__ import annotations

import argparse
import contextlib
import re
import sys
from typing import Any

from airlock_ai import config as cfgmod
from airlock_ai import llm, probe, serve
from airlock_common import jsonio, sessionlog

TOOL = "ai-selftest"
PROMPT = "Count from 1 to 40, separated by commas:"
# Qwen-family tokenizers write each digit as a token: 1 to 40 with commas is about 110 tokens.
MAX_TOKENS = 192
SEED = 42
EXPECTED = list(range(1, 41))


def counted(text: str) -> bool:
    """True when ``text`` holds the numbers 1 to 40 in order, one after another."""
    nums = [int(n) for n in re.findall(r"\d+", text)]
    return any(nums[i : i + len(EXPECTED)] == EXPECTED for i in range(len(nums)))


def verdict(eff: dict[str, Any], text: str, timings: dict[str, Any]) -> dict[str, Any]:
    """Judge one self-test from ``effective.json``, the reply and the server's timings."""
    place = eff.get("placement") or {}
    gpu_tier = int(eff.get("n_gpu_layers") or 0) > 0
    done, total = place.get("layers_offloaded"), place.get("layers_total")
    device, gpu_mib = serve.used_device(place)
    chosen = str(eff.get("chosen_device") or "")
    speed = timings.get("predicted_per_second")
    out: dict[str, Any] = {
        "tier": eff.get("tier"),
        "backend": eff.get("backend"),
        "model_id": eff.get("model_id"),
        "model_sha256": eff.get("model_sha256"),
        "device": device,
        "chosen_device": chosen,
        "server_devices": [d.get("description") for d in place.get("devices") or []],
        "gpu_memory_mib": round(gpu_mib, 1),
        "layers_offloaded": done,
        "layers_total": total,
        "tokens_per_second": round(float(speed), 1) if speed else None,
        "fallback_reason": eff.get("fallback_reason") or "",
        "answered": bool(text.strip()),
        "answer_correct": counted(text),
        "reply_excerpt": text.strip()[:120],
    }
    where = device or "the CPU"
    if not out["answered"]:
        out.update(ok=False, why="the model gave no answer")
    elif not out["answer_correct"]:
        out.update(
            ok=False,
            why=f"the model's answer on {where} was wrong or unreadable "
            f"({out['reply_excerpt'][:40]!r}, expected 1, 2, ... 40)",
        )
    elif out["fallback_reason"]:
        out.update(ok=False, why=f"{out['fallback_reason']}; it ran on {where}")
    elif not gpu_tier:
        out.update(ok=True, why="on the CPU (the probe found no GPU with enough memory)")
    elif done is None or total is None:
        out.update(ok=False, why="the server did not report where the model went")
    elif (
        chosen
        and device
        and " ".join(device.split()).casefold() != " ".join(chosen.split()).casefold()
    ):
        out.update(ok=False, why=f"it ran on {device}, not on the chosen GPU ({chosen})")
    elif done < total or not device:
        out.update(ok=False, why=f"only {done}/{total} layers were put on the GPU")
    else:
        out.update(
            ok=True,
            why=f"on {device} ({done}/{total} layers, {gpu_mib / 1024:.1f} GiB in GPU memory)",
        )
    return out


def line(result: dict[str, Any]) -> str:
    speed = result.get("tokens_per_second")
    rate = f", {speed} tokens/s" if speed else ""
    head = "OK" if result["ok"] else "FAILED"
    return f"AI self-test: {head}. {result['tier']} {result['model_id']} {result['why']}{rate}."


def run(choice: dict[str, Any], wait_s: float) -> dict[str, Any]:
    """Load the model through the normal server, ask the prompt, and judge the result."""
    client = llm.LlamaClient(timeout=wait_s)
    try:
        with llm.LlamaServer(client, wait_s=wait_s) as c:
            text, timings = c.complete(PROMPT, seed=SEED, max_tokens=MAX_TOKENS)
            eff = jsonio.load_json(llm.run_dir() / "effective.json")
    except (llm.LlmError, OSError, ValueError) as exc:
        return {"ok": False, "tier": choice.get("tier"), "model_id": "", "why": str(exc)}
    return verdict(eff if isinstance(eff, dict) else {}, text, timings)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog=TOOL,
        description="Start the local model, give it one short neutral prompt, and say where it "
        "ran (GPU or CPU) and how fast. Reads no evidence.",
    )
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    ap.add_argument(
        "--wait", type=float, default=900.0, help="seconds to wait for the model to load"
    )
    args = ap.parse_args(argv)
    try:
        cfg = cfgmod.load_ai_config()
    except cfgmod.ConfigError as exc:
        print(f"{TOOL}: {exc}. Fix the file or reinstall the image.", file=sys.stderr)
        return 2
    choice = probe.load_choice() or probe.choose_tier(config=cfg).to_dict()
    if choice.get("tier") in (None, "none"):
        print(f"{TOOL}: no model tier is staged. Restage ASSETS with AI tiers.", file=sys.stderr)
        return 2
    print("Loading the model (up to a few minutes from a USB drive) ...", flush=True)
    result = run(choice, args.wait)
    with contextlib.suppress(OSError):  # the session log is advisory here
        sessionlog.log_event(TOOL, "ai_selftest", **result)
    if args.json:
        print(jsonio.dumps(result))
    else:
        print(line(result))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
