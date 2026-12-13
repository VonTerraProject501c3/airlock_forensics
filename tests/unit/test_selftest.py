"""ai-selftest: one command that says where the local model ran (tasks 4B.13, 4B.10).

The launcher reads where llama-server put the model from its verbosity-4 log; the self-test
judges that and fails closed. On a real laptop (2026-11-24) checking this took several hand-typed
commands, because the server's default log level does not name the device or the layer count.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from airlock_ai import selftest, serve

COUNT = ", ".join(str(i) for i in range(1, 41))

# Lines as llama.cpp b12030 writes them at verbosity 4 (timestamp prefix on).
LOG_GPU = """\
0.00.678.405 I common_params_print_info: verbosity = 4 (adjust with the `-lv N` CLI arg)
0.00.678.406 T device_info:
0.00.678.407 T   - Vulkan0 : Test GPU 8GB (8188 MiB, 7799 MiB free)
0.00.678.408 T   - CPU      : Test CPU (65536 MiB, 60000 MiB free)
0.01.126.931 T load_tensors: offloaded 37/37 layers to GPU
0.01.126.932 T load_tensors:      Vulkan0 model buffer size =  4685.30 MiB
0.01.126.933 T load_tensors:   CPU_Mapped model buffer size =   333.84 MiB
"""


def _eff(**extra: object) -> dict:
    doc = {
        "tier": "tier2",
        "backend": "vulkan",
        "n_gpu_layers": 99,
        "model_id": "M",
        "model_sha256": "0" * 64,
        "fallback_reason": "",
        "placement": serve.placement(LOG_GPU),
    }
    doc.update(extra)
    return doc


def test_placement_reads_devices_layers_and_buffers():
    p = serve.placement(LOG_GPU)
    assert p["layers_offloaded"] == 37 and p["layers_total"] == 37
    assert p["devices"][0] == {
        "name": "Vulkan0",
        "description": "Test GPU 8GB",
        "total_mib": 8188,
        "free_mib": 7799,
    }
    assert p["model_buffers_mib"] == {"CPU_Mapped": 333.84, "Vulkan0": 4685.3}
    assert serve.placement("nothing logged")["layers_offloaded"] is None


def test_server_argv_logs_placement_to_a_file(tmp_path: Path):
    doc = {"tier": "tier2", "n_gpu_layers": 99, "models": [{"role": "model", "path": "/m"}]}
    cfg = {"llama": {"prefix": "/opt/llama"}}
    argv = serve.server_argv(cfg, doc, 8089, tmp_path / "s.log")
    assert argv[argv.index("--log-verbosity") + 1] == "4"
    assert argv[argv.index("--log-file") + 1] == str(tmp_path / "s.log")
    assert "--log-file" not in serve.server_argv(cfg, doc, 8089)


def test_all_layers_on_the_gpu_pass():
    r = selftest.verdict(_eff(), COUNT, {"predicted_per_second": 41.27})
    assert r["ok"] and r["device"] == "Test GPU 8GB" and r["tokens_per_second"] == 41.3
    assert selftest.line(r).startswith("AI self-test: OK. tier2 M on Test GPU 8GB (37/37 layers")


@pytest.mark.parametrize(
    ("eff", "text", "why"),
    [
        (_eff(placement=serve.placement(LOG_GPU.replace("37/37", "20/37"))), COUNT, "20/37"),
        (_eff(placement=serve.placement("")), COUNT, "did not report"),
        (
            _eff(fallback_reason="tier2 failed to load on the GPU; using the CPU tier"),
            COUNT,
            "using the CPU tier",
        ),
        (_eff(), "  ", "no answer"),
        # 4I.5: an answer is not enough; it must be the right one.
        (_eff(), "[]([]([]([]([]([]([]([]([]([]9{}", "wrong or unreadable"),
        (_eff(), "1, 2, 3, 4, 5, 7, 8", "wrong or unreadable"),
        # 4I.5: the model ran, correctly, but not on the GPU ai-probe chose.
        (_eff(chosen_device="Other GPU 8GB"), COUNT, "not on the chosen GPU (Other GPU 8GB)"),
    ],
    ids=["partial", "unreported", "fallback", "empty", "garbage", "miscount", "other-gpu"],
)
def test_anything_but_a_full_gpu_load_fails_closed(eff: dict, text: str, why: str):
    r = selftest.verdict(eff, text, {})
    assert not r["ok"] and why in r["why"]
    assert selftest.line(r).startswith("AI self-test: FAILED.")


def test_counting_is_checked_in_order():
    assert selftest.counted(COUNT)
    assert selftest.counted(" " + COUNT + ", 41, 42")
    assert selftest.counted("1,2,3,4,5,6,7,8,9,10," + ",".join(str(i) for i in range(11, 41)))
    assert not selftest.counted(", ".join(str(i) for i in range(1, 40)))
    assert not selftest.counted("")


def test_the_chosen_gpu_by_name_passes():
    r = selftest.verdict(_eff(chosen_device="  test gpu 8gb "), COUNT, {})
    assert r["ok"] and r["server_devices"] == ["Test GPU 8GB", "Test CPU"]


def test_cpu_tier_by_choice_passes():
    eff = _eff(tier="tier0", backend="cpu", n_gpu_layers=0, placement=serve.placement(""))
    r = selftest.verdict(eff, COUNT, {"predicted_per_second": 6.0})
    assert r["ok"] and "on the CPU" in r["why"]


class _Fake(BaseHTTPRequestHandler):
    def log_message(self, *_a: object) -> None:
        pass

    def _send(self, doc: dict) -> None:
        body = json.dumps(doc).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # /health
        self._send({"status": "ok"})

    def do_POST(self) -> None:  # /completion
        self.rfile.read(int(self.headers["Content-Length"]))
        self._send({"content": COUNT, "timings": {"predicted_per_second": 40.0}})


def test_main_logs_one_verdict(
    airlock_env: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    srv = HTTPServer(("127.0.0.1", 0), _Fake)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    run_dir = airlock_env / "run-llama"
    run_dir.mkdir()
    (run_dir / "effective.json").write_text(json.dumps(_eff()), encoding="utf-8")
    (airlock_env / "state" / "ai-tier.json").write_text('{"tier": "tier2"}', encoding="utf-8")
    monkeypatch.setenv("AIRLOCK_LLAMA_URL", f"http://127.0.0.1:{srv.server_port}")
    monkeypatch.setenv("AIRLOCK_LLAMA_RUN_DIR", str(run_dir))
    monkeypatch.setenv("AIRLOCK_LLAMA_NO_START", "1")
    try:
        assert selftest.main([]) == 0
    finally:
        srv.shutdown()
    out = capsys.readouterr().out.splitlines()
    assert out[-1] == (
        "AI self-test: OK. tier2 M on Test GPU 8GB (37/37 layers, 4.6 GiB in GPU memory), "
        "40.0 tokens/s."
    )
    logs = list((airlock_env / "session").glob("*.log"))
    events = [json.loads(x) for f in logs for x in f.read_text().splitlines()]
    assert any(e["event"] == "ai_selftest" and e["ok"] for e in events)
