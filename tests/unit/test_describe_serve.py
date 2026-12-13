"""llama-server launcher: 127.0.0.1 only, CPU fallback when a GPU tier fails to load, and the
model only on the GPU ai-probe chose, else the fallback the analyst chose (tasks 4B.3, 4B.10,
4I.2, 4I.3).

On 2026-11-29 the launcher was told "GPU 1", the server's sandbox could see only the integrated
GPU, and llama.cpp loaded the model there without an error. The fake server below behaves the
same way when ``FAKE_IGNORE_INDEX`` is set.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

from airlock_ai import config as cfgmod
from airlock_ai import fallback, serve

REPO = Path(__file__).resolve().parents[2]
PYLIB = REPO / "ansible" / "roles" / "session_tools" / "files" / "pylib"

FAKE_SERVER = r"""#!/usr/bin/env python3
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
args = sys.argv[1:]
opt = {args[i]: args[i + 1] for i in range(0, len(args) - 1) if args[i].startswith("-")}
with open(sys.argv[0] + ".calls", "a") as fh:
    fh.write(json.dumps({"argv": args, "vk": os.environ.get("GGML_VK_VISIBLE_DEVICES")}) + "\n")
gpu = int(opt.get("-ngl", "0")) > 0
if gpu and os.environ.get("FAKE_GPU_FAIL"):
    sys.exit("simulated: model failed to load on the GPU")
names = [n for n in os.environ.get("FAKE_DEVICES", "").split(",") if n]
if "--log-file" in opt:
    vk = int(os.environ.get("GGML_VK_VISIBLE_DEVICES") or 0)
    use = 0 if os.environ.get("FAKE_IGNORE_INDEX") else vk
    lines = ["0.00.001 T device_info:"]
    for i, n in enumerate(names):
        lines.append(f"0.00.002 T   - Vulkan{i} : {n} (8188 MiB, 7799 MiB free)")
    lines.append("0.00.003 T   - CPU      : Test CPU (65536 MiB, 60000 MiB free)")
    if gpu:
        lines.append("0.01.000 T load_tensors: offloaded 37/37 layers to GPU")
        lines.append(f"0.01.001 T load_tensors:      Vulkan{use} model buffer size =  4455.34 MiB")
    else:
        lines.append("0.01.000 T load_tensors: offloaded 0/37 layers to GPU")
    with open(opt["--log-file"], "w") as fh:
        fh.write("\n".join(lines) + "\n")
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"status":"ok"}')
HTTPServer((opt["--host"], int(opt["--port"])), H).serve_forever()
"""
VK = REPO / "tests" / "fixtures" / "vulkaninfo"
DISCRETE = "Synthetic discrete GPU"
INTEGRATED = "Synthetic integrated GPU"


def _free_port() -> int:
    import socket  # noqa: PLC0415

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _setup(root: Path) -> dict:
    prefix = root / "llama"
    (prefix / "bin").mkdir(parents=True)
    exe = prefix / "bin" / "llama-server"
    exe.write_text(FAKE_SERVER, encoding="utf-8")
    exe.chmod(0o755)
    cfg = json.loads(json.dumps(cfgmod.DEFAULT_AI_CONFIG))
    cfg["llama"]["prefix"] = str(prefix)
    for t in ("tier0", "tier2"):
        cfg["tiers"][t]["models"] = [
            {"id": f"{t}", "role": "model", "target": f"models/{t}/m.gguf"},
            {"id": f"{t}-mm", "role": "mmproj", "target": f"models/{t}/mm.gguf"},
        ]
        d = root / "assets" / "files" / "models" / t
        d.mkdir(parents=True)
        (d / "m.gguf").write_bytes(t.encode())
        (d / "mm.gguf").write_bytes(b"mm" + t.encode())
    (root / "etc" / "ai-tiers.json").write_text(json.dumps(cfg), encoding="utf-8")
    state = {
        "tier": "tier2",
        "n_gpu_layers": 99,
        "vulkan_device_index": 1,
        "device": {"index": 1, "name": DISCRETE, "type": "discrete"},
        "models": [
            {"role": "model", "path": str(root / "assets/files/models/tier2/m.gguf")},
            {"role": "mmproj", "path": str(root / "assets/files/models/tier2/mm.gguf")},
        ],
    }
    (root / "state" / "ai-tier.json").write_text(json.dumps(state), encoding="utf-8")
    return cfg


def _serve(root: Path, vulkaninfo: str, **fake: str) -> tuple[dict | None, int, list[dict]]:
    """Run the launcher with a fake vulkaninfo (a fixture) and server: (effective, rc, calls)."""
    bindir = root / "fakebin"
    bindir.mkdir(exist_ok=True)
    vk = bindir / "vulkaninfo"
    vk.write_text(f"#!/bin/sh\ncat '{VK / vulkaninfo}'\n", encoding="utf-8")
    vk.chmod(0o755)
    port = _free_port()
    run_dir = root / "run-llama"
    run_dir.mkdir(exist_ok=True)
    env = {
        **os.environ,
        "PYTHONPATH": str(PYLIB),
        "AIRLOCK_LLAMA_RUN_DIR": str(run_dir),
        "PATH": f"{bindir}:{os.environ['PATH']}",
        **fake,
    }
    child = subprocess.Popen(
        [sys.executable, "-m", "airlock_ai.serve", "--port", str(port), "--wait", "20"],
        env=env,
        stderr=subprocess.PIPE,
        text=True,
    )
    eff = run_dir / "effective.json"
    doc = None
    try:
        for _ in range(300):
            if eff.exists() or child.poll() is not None:
                break
            time.sleep(0.1)
        if eff.exists():
            doc = json.loads(eff.read_text(encoding="utf-8"))
            assert eff.stat().st_mode & 0o777 == 0o644  # ai-selftest reads it without root
            assert doc["listen"] == f"127.0.0.1:{port}"
    finally:
        if child.poll() is None:
            child.send_signal(signal.SIGTERM)
        rc = child.wait(timeout=20)
    calls_file = root / "llama/bin/llama-server.calls"
    calls = (
        [json.loads(x) for x in calls_file.read_text().splitlines()] if calls_file.exists() else []
    )
    for c in calls:
        assert c["argv"][c["argv"].index("--host") + 1] == "127.0.0.1"
    return doc, rc, calls


def _ngl(call: dict) -> str:
    return call["argv"][call["argv"].index("-ngl") + 1]


def test_gpu_failure_falls_back_to_cpu_tier(airlock_env: Path):
    _setup(airlock_env)
    doc, _, calls = _serve(
        airlock_env, "laptop-integrated-plus-discrete-8gb.txt", FAKE_GPU_FAIL="1"
    )
    assert doc is not None
    assert doc["tier"] == "tier0"
    assert doc["backend"] == "cpu"
    assert "failed to load on the GPU" in doc["fallback_reason"]
    assert doc["fallback"] == {"choice": "cpu", "source": "default"}
    assert doc["model_path"].endswith("tier0/m.gguf")
    assert len(doc["model_sha256"]) == 64
    assert [_ngl(c) for c in calls] == ["99", "0"]
    assert calls[0]["vk"] == "1"


def test_the_chosen_gpu_runs_the_model(airlock_env: Path):
    _setup(airlock_env)
    doc, _, calls = _serve(
        airlock_env,
        "laptop-integrated-plus-discrete-8gb.txt",
        FAKE_DEVICES=f"{INTEGRATED},{DISCRETE}",
    )
    assert doc is not None and doc["tier"] == "tier2" and doc["fallback_reason"] == ""
    assert doc["chosen_device"] == DISCRETE
    assert len(calls) == 1 and calls[0]["vk"] == "1"


def test_a_gpu_the_server_cannot_see_is_never_loaded(airlock_env: Path):
    # The sandbox sees only the integrated GPU: nothing is loaded on the GPU at all.
    _setup(airlock_env)
    doc, _, calls = _serve(airlock_env, "integrated-shared.txt", FAKE_DEVICES=INTEGRATED)
    assert doc is not None and doc["backend"] == "cpu"
    assert (
        f"the chosen GPU ({DISCRETE}) is not visible to the model server"
        in (doc["fallback_reason"])
    )
    assert [_ngl(c) for c in calls] == ["0"]


def test_a_model_that_lands_on_another_device_is_stopped(airlock_env: Path):
    # 2026-11-29: told GPU 1, llama.cpp loaded on GPU 0 without an error.
    _setup(airlock_env)
    doc, _, calls = _serve(
        airlock_env,
        "laptop-integrated-plus-discrete-8gb.txt",
        FAKE_DEVICES=f"{INTEGRATED},{DISCRETE}",
        FAKE_IGNORE_INDEX="1",
    )
    assert doc is not None and doc["backend"] == "cpu" and doc["tier"] == "tier0"
    assert (
        f"the model went to {INTEGRATED}, not to the chosen GPU ({DISCRETE})"
        in (doc["fallback_reason"])
    )
    assert [_ngl(c) for c in calls] == ["99", "0"]


def test_fallback_off_stops_the_ai_for_the_boot(airlock_env: Path):
    _setup(airlock_env)
    fallback.save("off", "analyst")
    doc, rc, calls = _serve(airlock_env, "integrated-shared.txt", FAKE_DEVICES=INTEGRATED)
    assert doc is None and rc == serve.EXIT_AI_OFF and calls == []


def test_fallback_integrated_uses_the_integrated_gpu(airlock_env: Path):
    _setup(airlock_env)
    fallback.save("integrated", "analyst")
    doc, _, calls = _serve(airlock_env, "integrated-shared.txt", FAKE_DEVICES=INTEGRATED)
    assert doc is not None and doc["tier"] == "tier2" and doc["backend"] == "vulkan"
    assert f"using the integrated GPU ({INTEGRATED})" in doc["fallback_reason"]
    assert doc["fallback"] == {"choice": "integrated", "source": "analyst"}
    assert [(_ngl(c), c["vk"]) for c in calls] == [("99", "0")]


def test_locate_and_device_check_compare_names_not_indexes():
    text = (VK / "laptop-integrated-plus-discrete-8gb.txt").read_text()
    doc = {"tier": "tier2", "n_gpu_layers": 99, "device": {"name": DISCRETE.upper()}}
    assert serve.locate(doc, text) == (1, "")
    assert serve.locate({**doc, "device": None}, text)[1].endswith(
        "does not name the GPU it was chosen for"
    )
    place = serve.placement(
        f"- Vulkan0 : {INTEGRATED} (1 MiB, 1 MiB free)\n"
        f"- Vulkan1 : {DISCRETE} (8 MiB, 8 MiB free)\n"
        "offloaded 37/37 layers to GPU\nVulkan1 model buffer size = 4000.0 MiB\n"
    )
    assert serve.device_check(doc, place) == ""
    assert "did not report" in serve.device_check(doc, serve.placement(""))
    assert serve.device_check({**doc, "n_gpu_layers": 0}, serve.placement("")) == ""


def test_server_argv_binds_loopback_only(airlock_env: Path):
    cfg = _setup(airlock_env)
    argv = serve.server_argv(
        cfg,
        {
            "tier": "tier0",
            "n_gpu_layers": 0,
            "models": [{"role": "model", "path": "/m"}, {"role": "mmproj", "path": "/mm"}],
        },
        8089,
    )
    assert argv[argv.index("--host") + 1] == "127.0.0.1"
    assert "0.0.0.0" not in argv  # noqa: S104 - asserting it is absent
    assert argv[argv.index("--mmproj") + 1] == "/mm"
    assert argv[argv.index("--temp") + 1] == "0"
    # Task 4M.7: a picture takes a bounded share of the prompt (with the model's own limit the
    # first full content run spent about 8.7 s on each description).
    assert argv[argv.index("--image-max-tokens") + 1] == "1024"


def test_the_picture_token_limit_comes_from_the_config(airlock_env: Path):
    cfg = _setup(airlock_env)
    with_pictures = {
        "tier": "tier0",
        "n_gpu_layers": 0,
        "models": [{"role": "model", "path": "/m"}, {"role": "mmproj", "path": "/mm"}],
    }
    assert cfgmod.DEFAULT_AI_CONFIG["llama"]["image_max_tokens"] == 1024
    cfg["llama"]["image_max_tokens"] = 512
    argv = serve.server_argv(cfg, with_pictures, 8089)
    assert argv[argv.index("--image-max-tokens") + 1] == "512"
    cfg["llama"]["image_max_tokens"] = 0  # 0: the model's own limit
    assert "--image-max-tokens" not in serve.server_argv(cfg, with_pictures, 8089)
    # A model with no picture part is not given the flag.
    cfg["llama"]["image_max_tokens"] = 512
    text_only = {**with_pictures, "models": [{"role": "model", "path": "/m"}]}
    assert "--image-max-tokens" not in serve.server_argv(cfg, text_only, 8089)


def test_the_sample_size_comes_from_the_config(airlock_env: Path):
    assert cfgmod.sample_pictures() == 1000
    assert cfgmod.sample_pictures({"describe": {"sample_pictures": 250}}) == 250
    assert cfgmod.sample_pictures({"describe": {"sample_pictures": -5}}) == 0
    assert cfgmod.sample_pictures({"describe": {"sample_pictures": "many"}}) == 1000
    path = cfgmod.ai_config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"describe": {"sample_pictures": 40}}), encoding="utf-8")
    assert cfgmod.sample_pictures() == 40
    assert cfgmod.load_ai_config()["llama"]["image_max_tokens"] == 1024  # other keys stay
