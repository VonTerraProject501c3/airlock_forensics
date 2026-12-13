"""Launcher for ``llama-server`` under systemd (task 4B.10; unit in the ``tools_ai`` role).

``llama-server.service`` runs ``python3 -m airlock_ai.serve``. It:

* reads the tier chosen at boot (``/var/lib/airlock/ai-tier.json`` from ``ai-probe --write``),
  or probes again if there is none; while ``ai-benchmark`` runs, its unexpired override
  (``ai-tier-override.json``, task 4H.12) wins;
* starts ``/opt/llama/bin/llama-server`` bound to 127.0.0.1 only (any other host is refused),
  on the back-end port that ``systemd-socket-proxyd`` forwards ``127.0.0.1:8088`` to;
* for a GPU tier, finds the chosen GPU by name in its own Vulkan device list (``vulkaninfo`` run
  inside the server's sandbox, whose list can differ from the one ai-probe saw outside it) and
  passes that index; a GPU it cannot see is not used (task 4I.2);
* waits for ``/health``, then checks in the server's log that the model went to the chosen GPU.
  If the GPU is not visible, the model fails to load, or it went to another device, the server
  is stopped and the fallback the analyst chose for this boot is used (``airlock_ai.fallback``,
  task 4I.3): the CPU tier (default), the integrated GPU, or no AI (exit status 3); the reason is
  recorded;
* hashes the loaded model and projector files and writes them, with the tier and back end, to
  ``/run/airlock-llama/effective.json`` for the provenance columns;
* runs the server at log verbosity 4 with a log file in that folder, and copies into
  ``effective.json`` (readable by all: it holds no evidence) where the model went
  (``placement``: the devices the server saw, the layers it offloaded and the model buffers per
  device), so ``ai-selftest`` can say whether the GPU was used without reading the journal;
* tells systemd it is ready (``sd_notify READY=1``) and passes SIGTERM on to the server.
"""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from types import FrameType
from typing import Any

from airlock_ai import config as cfgmod
from airlock_ai import fallback as fallback_mod
from airlock_ai import llm, probe
from airlock_common import jsonio, timeutil

HOST = "127.0.0.1"
LOG_NAME = "llama-server.log"
EXIT_AI_OFF = llm.EXIT_AI_OFF  # the chosen GPU is unusable and the fallback is "off"
# Lines llama-server writes at verbosity 4 (llama.cpp common_params_print_info, llama-model.cpp).
_DEVICE_RE = re.compile(r"- (\S+)\s*: (.+?) \((\d+) MiB, (\d+) MiB free\)")
_OFFLOAD_RE = re.compile(r"offloaded (\d+)/(\d+) layers to GPU")
_BUFFER_RE = re.compile(r"(\S+) model buffer size =\s*([\d.]+) MiB")


def notify(message: str) -> None:
    """Send ``message`` to systemd's notify socket, if there is one (stdlib sd_notify)."""
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    with contextlib.suppress(OSError), socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.connect(addr)
        s.sendall(message.encode())


def _models(doc: dict[str, Any]) -> tuple[str, str]:
    model = mmproj = ""
    for m in doc.get("models", []):
        if m.get("role") == "mmproj":
            mmproj = str(m.get("path", ""))
        else:
            model = model or str(m.get("path", ""))
    return model, mmproj


def gpu_layers(doc: dict[str, Any]) -> int:
    """Layers to put on the GPU: 0 none, a count, or -1 for as many as fit (``-ngl auto``)."""
    return int(doc.get("n_gpu_layers", 0))


def server_argv(
    cfg: dict[str, Any], doc: dict[str, Any], port: int, log_file: Path | None = None
) -> list[str]:
    model, mmproj = _models(doc)
    if not model:
        raise RuntimeError(f"tier {doc.get('tier')} has no model file staged")
    llama = cfg["llama"]
    argv = [
        str(Path(llama["prefix"]) / "bin" / "llama-server"),
        "--host",
        HOST,
        "--port",
        str(port),
        "-m",
        model,
        "-ngl",
        "auto" if gpu_layers(doc) < 0 else str(gpu_layers(doc)),
        "--ctx-size",
        str(int(llama.get("ctx_size", 8192))),
        "--seed",
        str(int(llama.get("seed", 42))),
        "--temp",
        "0",
        "--parallel",
        "1",
        "--no-webui",
    ]
    if gpu_layers(doc) < 0:  # split between the card and system memory: llama.cpp fits it
        argv += ["--fit", "on"]
    if mmproj:
        argv += ["--mmproj", mmproj]
        # Task 4M.7: a picture takes at most this many tokens of the prompt (0: the model's own).
        image_tokens = int(llama.get("image_max_tokens") or 0)
        if image_tokens > 0:
            argv += ["--image-max-tokens", str(image_tokens)]
    if log_file is not None:
        argv += ["--log-verbosity", "4", "--log-file", str(log_file)]
    return argv


def placement(log_text: str) -> dict[str, Any]:
    """Where llama-server put the model, from its verbosity-4 log. Empty values if not logged."""
    devices = [
        {"name": m[1], "description": m[2], "total_mib": int(m[3]), "free_mib": int(m[4])}
        for m in _DEVICE_RE.finditer(log_text)
    ]
    offload = _OFFLOAD_RE.search(log_text)
    buffers = {m[1]: float(m[2]) for m in _BUFFER_RE.finditer(log_text)}
    return {
        "devices": devices,
        "layers_offloaded": int(offload[1]) if offload else None,
        "layers_total": int(offload[2]) if offload else None,
        "model_buffers_mib": dict(sorted(buffers.items())),
    }


def read_placement(log_file: Path | None, wait_s: float = 3.0) -> dict[str, Any]:
    """``placement`` of ``log_file``; the log is written by a thread, so allow it a moment."""
    found = placement("")
    if log_file is None:
        return found
    deadline = time.monotonic() + wait_s
    while True:
        with contextlib.suppress(OSError):
            found = placement(log_file.read_text(encoding="utf-8", errors="replace"))
        if found["layers_offloaded"] is not None or time.monotonic() >= deadline:
            return found
        time.sleep(0.2)


def _healthy(port: int) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"http://{HOST}:{port}/health", timeout=5) as resp:
            return resp.status == 200
    except OSError:
        return False


def start(
    cfg: dict[str, Any],
    doc: dict[str, Any],
    port: int,
    wait_s: float,
    log_file: Path | None = None,
) -> subprocess.Popen[bytes] | None:
    """Start the server for ``doc``'s tier; None if it exits or never becomes ready."""
    if log_file is not None:  # a CPU fallback must not read the failed GPU attempt's lines
        with contextlib.suppress(OSError):
            log_file.unlink(missing_ok=True)
    env = dict(os.environ)
    dev = doc.get("vulkan_device_index")
    if gpu_layers(doc) != 0 and dev is not None:
        env["GGML_VK_VISIBLE_DEVICES"] = str(dev)
    child = subprocess.Popen(server_argv(cfg, doc, port, log_file), env=env)
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        if child.poll() is not None:
            return None
        if _healthy(port):
            return child
        time.sleep(1)
    stop(child)
    return None


def stop(child: subprocess.Popen[bytes]) -> None:
    child.terminate()
    with contextlib.suppress(subprocess.TimeoutExpired):
        child.wait(timeout=30)
    if child.poll() is None:
        child.kill()


def _norm(name: object) -> str:
    return " ".join(str(name or "").split()).casefold()


def chosen_device(doc: dict[str, Any]) -> dict[str, Any] | None:
    """The GPU a GPU tier was chosen for (``device`` from ai-probe), or None for the CPU."""
    dev = doc.get("device")
    if gpu_layers(doc) == 0 or not isinstance(dev, dict):
        return None
    return dev


def locate(doc: dict[str, Any], vulkaninfo_text: str) -> tuple[int | None, str]:
    """Index of the chosen GPU in this process's own device list, or None and the reason."""
    dev = chosen_device(doc)
    if dev is None or not dev.get("name"):
        return None, f"{doc.get('tier')} does not name the GPU it was chosen for"
    try:
        devices, _ = probe.parse_vulkaninfo(vulkaninfo_text)
    except probe.ProbeError:
        devices = []
    for d in devices:
        if _norm(d.name) == _norm(dev["name"]):
            return d.index, ""
    seen = ", ".join(d.name for d in devices) or "no GPU"
    return (
        None,
        f"the chosen GPU ({dev['name']}) is not visible to the model server (it sees {seen})",
    )


def used_device(place: dict[str, Any]) -> tuple[str, float]:
    """The non-CPU device holding the most model memory, and that memory in MiB."""
    buffers = {k: v for k, v in (place.get("model_buffers_mib") or {}).items() if "CPU" not in k}
    names = {d.get("name"): d.get("description") for d in place.get("devices") or []}
    if not buffers:
        return "", 0.0
    name = max(buffers, key=lambda k: buffers[k])
    return str(names.get(name) or name), float(buffers[name])


def device_check(doc: dict[str, Any], place: dict[str, Any]) -> str:
    """Empty if the model went where it was meant to; else why not (fail closed)."""
    dev = chosen_device(doc)
    if dev is None:
        return ""
    if place.get("layers_offloaded") is None:
        return "the model server did not report where the model went"
    used, _ = used_device(place)
    if not used:
        return f"the model went to the CPU, not to the chosen GPU ({dev.get('name')})"
    if _norm(used) != _norm(dev.get("name")):
        return f"the model went to {used}, not to the chosen GPU ({dev.get('name')})"
    return ""


def integrated_alternative(doc: dict[str, Any], vulkaninfo_text: str) -> dict[str, Any] | None:
    """``doc``'s tier on the first integrated GPU the server can see, or None."""
    try:
        devices, _ = probe.parse_vulkaninfo(vulkaninfo_text)
    except probe.ProbeError:
        return None
    for d in devices:
        if d.device_type == "integrated":
            return {**doc, "device": d.to_dict(), "vulkan_device_index": d.index}
    return None


def attempt(  # noqa: PLR0917 - one call per attempt, every value needed
    cfg: dict[str, Any],
    doc: dict[str, Any],
    port: int,
    wait_s: float,
    log_file: Path | None,
    vulkaninfo_text: str,
) -> tuple[subprocess.Popen[bytes] | None, dict[str, Any], str]:
    """Run ``doc``'s tier where it was chosen to run: (server, placement, why it is not usable)."""
    if gpu_layers(doc) != 0:
        index, why = locate(doc, vulkaninfo_text)
        if why:
            return None, {}, why
        doc = {**doc, "vulkan_device_index": index}
    child = start(cfg, doc, port, wait_s, log_file)
    if child is None:
        where = "on the GPU" if gpu_layers(doc) != 0 else "on the CPU"
        return None, {}, f"{doc.get('tier')} failed to load {where}"
    place = read_placement(log_file)
    why = device_check(doc, place)
    if why:
        stop(child)
        return None, place, why
    return child, place, ""


def cpu_fallback(cfg: dict[str, Any]) -> dict[str, Any]:
    choice = probe.choose_tier(vulkaninfo_text="", config=cfg)  # no GPU: CPU tier
    return choice.to_dict()


def main(argv: list[str] | None = None) -> int:  # noqa: PLR0915 - one start sequence
    ap = argparse.ArgumentParser(prog="airlock-llama-serve")
    ap.add_argument("--port", type=int, default=None, help="back-end port on 127.0.0.1")
    ap.add_argument("--wait", type=float, default=900.0, help="seconds to wait for /health")
    args = ap.parse_args(argv)
    cfg = cfgmod.load_ai_config()
    port = args.port or int(cfg["llama"].get("backend_port", 8089))
    override = probe.load_override()
    doc = override or probe.load_choice() or probe.choose_tier(config=cfg).to_dict()
    if doc.get("tier") in (None, "none"):
        print(
            "airlock-llama-serve: no model tier is staged. Restage ASSETS with AI tiers.",
            file=sys.stderr,
        )
        return 1
    fallback_reason = ""
    fallback_used: dict[str, Any] = {}
    chosen = chosen_device(doc)
    run_dir = llm.run_dir()
    log_file = run_dir / LOG_NAME if run_dir.is_dir() else None
    vk_text = probe.run_vulkaninfo() if gpu_layers(doc) != 0 else ""
    child, place, why = attempt(cfg, doc, port, args.wait, log_file, vk_text)
    if child is None and gpu_layers(doc) != 0:
        fallback_used = fallback_mod.load()
        choice = fallback_used["choice"]
        print(f"airlock-llama-serve: {why}", file=sys.stderr)
        if choice == "off":
            print(
                "airlock-llama-serve: the AI is off for this boot, as chosen "
                f"({fallback_used['source']}).",
                file=sys.stderr,
            )
            notify(f"STATUS=AI off: {why}")
            return EXIT_AI_OFF
        if choice == "integrated":
            alt = integrated_alternative(doc, vk_text)
            if alt is None:
                why = f"{why}; the server sees no integrated GPU"
            else:
                child, place, why_alt = attempt(cfg, alt, port, args.wait, log_file, vk_text)
                if child is not None:
                    doc = alt
                    fallback_reason = f"{why}; using the integrated GPU ({alt['device']['name']})"
                else:
                    why = f"{why}; the integrated GPU: {why_alt}"
        if child is None:
            fallback_reason = f"{why}; using the CPU tier"
            doc = cpu_fallback(cfg)
            if doc.get("tier") != "none":
                child, place, _ = attempt(cfg, doc, port, args.wait, log_file, "")
        print(f"airlock-llama-serve: {fallback_reason}", file=sys.stderr)
    if child is None:
        print(
            "airlock-llama-serve: llama-server did not start. See the log above.", file=sys.stderr
        )
        return 1
    model, mmproj = _models(doc)
    effective = {
        "schema": 1,
        "utc": timeutil.iso(),
        "tier": doc.get("tier"),
        "backend": "vulkan" if gpu_layers(doc) != 0 else "cpu",
        "n_gpu_layers": gpu_layers(doc),
        "override": bool(override),
        "model_id": doc.get("model_id") or Path(model).name,
        "model_path": model,
        "model_sha256": llm.file_sha256(model),
        "mmproj_path": mmproj,
        "mmproj_sha256": llm.file_sha256(mmproj) if mmproj else "",
        "fallback_reason": fallback_reason,
        "fallback": fallback_used,
        "chosen_device": (chosen or {}).get("name", ""),
        "listen": f"{HOST}:{port}",
        "placement": place or read_placement(log_file),
    }
    with contextlib.suppress(OSError):
        jsonio.dump_json(run_dir / "effective.json", effective)
        (run_dir / "effective.json").chmod(0o644)
    notify("READY=1")

    def _forward(signum: int, _frame: FrameType | None) -> None:
        with contextlib.suppress(ProcessLookupError):
            child.send_signal(signum)

    signal.signal(signal.SIGTERM, _forward)
    signal.signal(signal.SIGINT, _forward)
    code = child.wait()
    notify("STOPPING=1")
    return 0 if code in (0, -signal.SIGTERM) else 1


if __name__ == "__main__":
    raise SystemExit(main())
