"""ai-benchmark: every staged tier this PC can run, measured through the normal server (4H.12).

The tier for each run goes to the server as an expiring override that the boot probe removes,
so a benchmark can never leave sessions on another tier. The summary carries counts, times and
capacities only (no file names, descriptions or device names); each answer is in details.jsonl,
labelled AI-generated with the model and prompt SHA-256. The model server here is a fake that
loads whatever tier the override names, as airlock_ai.serve does; the pictures are the neutral
test fixtures, which test the plumbing and measure nothing about a model.
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

from airlock_ai import benchmark, llm, probe, serve
from airlock_ai import config as cfgmod
from airlock_common import jsonio

REPO = Path(__file__).resolve().parents[2]
NEUTRAL = REPO / "tests" / "fixtures" / "ai" / "neutral"
GIB = 1024**3


def _cfg(staged: tuple[str, ...] = ("tier0", "tier1", "tier2", "tier4")) -> dict[str, Any]:
    cfg = cfgmod.load_ai_config()
    mins = {"tier0": 0, "tier1": 4, "tier2": 6, "tier3": 10, "tier4": 20}
    cfg["tiers"] = {
        t: {
            "min_vram_gib": m,
            "cpu_ok": t == "tier0",
            "model_id": f"Model {t}",
            "models": [{"pin": f"{t}_model", "role": "model", "target": f"models/{t}.gguf"}],
        }
        for t, m in mins.items()
    }
    cfg["tiers_on_image"] = list(mins)
    files = cfgmod.asset_file("models")
    assert files is not None
    files.mkdir(parents=True, exist_ok=True)
    for t in staged:
        (files / f"{t}.gguf").write_bytes(f"GGUF {t}".encode())
    return cfg


def _choice(gpu_gib: float | None) -> probe.TierChoice:
    dev = None
    if gpu_gib is not None:
        dev = probe.Device(index=1, name="Test GPU", device_type="discrete")
        dev.usable_bytes = int(gpu_gib * GIB)
    return probe.TierChoice("tier2", 99, "test", dev, [dev] if dev else [], 64 * GIB, 8, "json")


class FakeClient:
    """Answers like llama-server for the tier the override set (see FakeServer)."""

    def __init__(self, replies: dict[str, str]) -> None:
        self.replies = replies
        self.tier = ""
        self.base_url = "http://127.0.0.1:8088"

    def complete(self, prompt: str, *, seed: int, max_tokens: int) -> tuple[str, dict[str, Any]]:
        count = ", ".join(str(i) for i in range(1, 41))
        return count, {"predicted_per_second": {"tier0": 9.0}.get(self.tier, 41.27)}

    def chat(self, system_prompt: str, **_kw: Any) -> llm.Reply:
        text = self.replies.get(self.tier, "A grey square on white. It has no text.")
        return llm.Reply(text, llm.is_refusal(text), "stop", text[:40])


@pytest.fixture
def fake_server(airlock_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict:
    """llm.LlamaServer that loads the override's tier and writes effective.json like serve."""
    run_dir = tmp_path / "run-llama"
    run_dir.mkdir()
    monkeypatch.setenv(llm.RUN_DIR_ENV, str(run_dir))
    state: dict[str, Any] = {"loads": [], "partial": set()}

    class FakeServer:
        def __init__(self, client: FakeClient, **_kw: Any) -> None:
            self.client = client

        def __enter__(self) -> FakeClient:
            doc = probe.load_override()
            assert doc is not None, "the benchmark starts the server only with its override set"
            model = serve._models(doc)[0]
            layers = int(doc["n_gpu_layers"])
            on_gpu = (
                0 if layers == 0 else (20 if layers < 0 or doc["tier"] in state["partial"] else 37)
            )
            jsonio.dump_json(
                run_dir / "effective.json",
                {
                    "tier": doc["tier"],
                    "n_gpu_layers": layers,
                    "model_id": doc["model_id"],
                    "model_path": model,
                    "model_sha256": llm.file_sha256(model),
                    "mmproj_sha256": "",
                    "fallback_reason": "",
                    "placement": {
                        "layers_offloaded": on_gpu,
                        "layers_total": 37,
                        "model_buffers_mib": {"Vulkan1": 4685.3} if on_gpu else {},
                        "devices": [{"name": "Vulkan1", "description": "Test GPU"}],
                    },
                },
            )
            state["loads"].append((doc["tier"], layers, serve.server_argv(_cfg(), doc, 8089)))
            self.client.tier = doc["tier"]
            return self.client

        def __exit__(self, *_exc: object) -> None:
            return None

    monkeypatch.setattr(llm, "LlamaServer", FakeServer)
    monkeypatch.setattr(benchmark, "stop_server", lambda _c: None)
    return state


def test_plan_runs_whole_gpu_cpu_and_split(airlock_env: Path) -> None:
    cfg = _cfg()
    runs = benchmark.plan_runs(_choice(8.0), cfg)
    assert [(r.tier, r.mode, r.n_gpu_layers) for r in runs] == [
        ("tier0", "cpu", 0),
        ("tier1", "gpu", 99),
        ("tier2", "gpu", 99),
        ("tier4", "split", -1),  # tier3 is not staged
    ]
    assert runs[-1].use == "chat window only" and runs[1].use == "all AI work"
    assert [r.tier for r in benchmark.plan_runs(_choice(8.0), cfg, split=False)] == [
        "tier0",
        "tier1",
        "tier2",
    ]
    assert [r.tier for r in benchmark.plan_runs(_choice(None), cfg)] == ["tier0"]


def test_override_expires_and_the_boot_probe_removes_it(airlock_env: Path) -> None:
    cfg = _cfg()
    run = benchmark.plan_runs(_choice(8.0), cfg)[-1]
    now = dt.datetime(2026, 11, 29, 12, tzinfo=dt.UTC)
    jsonio.dump_json(cfgmod.tier_override_path(), benchmark.override_doc(_choice(8.0), run, now))
    doc = probe.load_override(now=now)
    assert doc is not None and doc["tier"] == "tier4" and doc["n_gpu_layers"] == -1
    assert probe.load_override(now=now + dt.timedelta(hours=benchmark.OVERRIDE_HOURS)) is None
    cfgmod.tier_override_path().write_text("not json", encoding="utf-8")
    assert probe.load_override(now=now) is None
    jsonio.dump_json(cfgmod.tier_override_path(), benchmark.override_doc(_choice(8.0), run, now))
    vk = REPO / "tests" / "fixtures" / "vulkaninfo"
    sample = next(iter(sorted(vk.glob("*.txt"))), None) if vk.is_dir() else None
    args = ["--write", "--no-model-check"] + (["--vulkaninfo", str(sample)] if sample else [])
    probe.main(args)
    assert not cfgmod.tier_override_path().exists(), "ai-probe --write at boot drops a leftover"


def test_split_run_asks_llama_cpp_to_fit_the_layers() -> None:
    doc = {"tier": "tier4", "n_gpu_layers": -1, "models": [{"role": "model", "path": "/m"}]}
    argv = serve.server_argv({"llama": {"prefix": "/opt/llama"}}, doc, 8089)
    assert argv[argv.index("-ngl") + 1] == "auto"
    assert argv[argv.index("--fit") + 1] == "on"
    whole = serve.server_argv(
        {"llama": {"prefix": "/opt/llama"}}, {**doc, "n_gpu_layers": 99}, 8089
    )
    assert whole[whole.index("-ngl") + 1] == "99" and "--fit" not in whole


def _pictures(tmp_path: Path) -> Path:
    folder = tmp_path / "pictures"
    (folder / "sub").mkdir(parents=True)
    for name in ("landscape.png", "shapes-circle.png"):
        shutil.copy(NEUTRAL / name, folder / name)
    shutil.copy(NEUTRAL / "shapes-triangle.png", folder / "sub" / "triangle.png")
    (folder / "notes.txt").write_text("not a picture", encoding="utf-8")
    return folder


def test_benchmark_measures_each_tier_and_keeps_names_out_of_the_summary(
    fake_server: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    cfg = _cfg()
    monkeypatch.setattr(cfgmod, "load_ai_config", lambda *_a: cfg)
    monkeypatch.setattr(probe, "choose_tier", lambda **_kw: _choice(8.0))
    replies = {
        "tier0": "",
        "tier1": "I can't help with that.",
        "tier4": "A grey square. Two. Three.",
    }
    monkeypatch.setattr(llm, "LlamaClient", lambda **_kw: FakeClient(replies))
    folder = _pictures(tmp_path)
    (folder / "expected.csv").write_text(
        "file,words\nlandscape.png,hill;sky\nsub/triangle.png,square\n", encoding="utf-8"
    )
    out = tmp_path / "results"
    assert benchmark.main(["--images", str(folder), "--out", str(out)]) == 0
    assert [t for t, _n, _a in fake_server["loads"]] == ["tier0", "tier1", "tier2", "tier4"]
    assert not cfgmod.tier_override_path().exists(), "the override is removed at the end"

    summ = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    by = {r["tier"]: r for r in summ["runs"]}
    assert by["tier0"]["images"]["empty"] == 3 and by["tier0"]["tokens_per_second"] == 9.0
    assert by["tier1"]["images"]["declined"] == 3
    assert by["tier2"]["images"]["answered"] == 3 and by["tier2"]["images"]["expected_hits"] == 1
    assert by["tier2"]["images"]["expected_checked"] == 2
    assert by["tier4"]["mode"] == "split" and by["tier4"]["layers_offloaded"] == 20
    assert by["tier4"]["images"]["over_two_sentences"] == 3
    assert by["tier2"]["model_sha256"] == llm.file_sha256(
        str(cfgmod.asset_file("models/tier2.gguf"))
    )
    assert len(by["tier2"]["prompt_sha256"]) == 64
    assert summ["pc"] == {"gpu_usable_gib": 8.0, "gpu_type": "discrete", "memory_gib": 64.0}
    text = (out / "summary.json").read_text(encoding="utf-8")
    for leak in ("landscape", "triangle", "grey square", "Test GPU", "hill"):
        assert leak not in text, leak

    rows = [json.loads(x) for x in (out / "details.jsonl").read_text(encoding="utf-8").splitlines()]
    assert len(rows) == 12 and {r["file"] for r in rows} == {
        "landscape.png",
        "shapes-circle.png",
        "sub/triangle.png",
    }
    assert all(r["ai_generated"] and r["label"] == benchmark.AI_LABEL for r in rows)
    assert all(len(r["model_sha256"]) == 64 and len(r["prompt_sha256"]) == 64 for r in rows)
    assert "tier4" in capsys.readouterr().out


def test_a_gpu_tier_not_wholly_on_the_gpu_fails_closed(
    fake_server: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = _cfg(staged=("tier0", "tier2"))
    monkeypatch.setattr(cfgmod, "load_ai_config", lambda *_a: cfg)
    monkeypatch.setattr(probe, "choose_tier", lambda **_kw: _choice(8.0))
    monkeypatch.setattr(llm, "LlamaClient", lambda **_kw: FakeClient({}))
    fake_server["partial"].add("tier2")
    out = tmp_path / "results"
    assert benchmark.main(["--out", str(out)]) == 1
    by = {r["tier"]: r for r in json.loads((out / "summary.json").read_text())["runs"]}
    assert by["tier0"]["ok"] and not by["tier2"]["ok"]
    assert "only 20/37 layers on the GPU" in by["tier2"]["why"]
    assert not cfgmod.tier_override_path().exists()


@pytest.mark.parametrize(
    ("csv_text", "why"),
    [
        ("file,words\nmissing.png,cat\n", "missing.png is not in"),
        ("file,words\nlandscape.png,\n", "needs a file and at least one word"),
    ],
)
def test_bad_expected_list_or_folder_is_refused(
    airlock_env: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, csv_text, why
) -> None:
    cfg = _cfg()
    monkeypatch.setattr(cfgmod, "load_ai_config", lambda *_a: cfg)
    monkeypatch.setattr(probe, "choose_tier", lambda **_kw: _choice(8.0))
    folder = _pictures(tmp_path)
    (folder / "expected.csv").write_text(csv_text, encoding="utf-8")
    assert benchmark.main(["--images", str(folder)]) == 2
    assert why in capsys.readouterr().err
    empty = tmp_path / "empty"
    empty.mkdir()
    assert benchmark.main(["--images", str(empty)]) == 2
    assert not cfgmod.tier_override_path().exists()


def test_sentences_and_hits() -> None:
    assert benchmark.sentences("") == 0
    assert benchmark.sentences("One thing. Another thing.") == 2
    assert benchmark.sentences("No full stop") == 1
    assert benchmark.sentences("Dr. Who? Yes! Fine") == 4
    assert benchmark.hit("A red Car.", ["car"]) and not benchmark.hit("A carpet.", ["car"])


def test_a_fast_wrong_answer_is_no_result(
    fake_server: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Task 4I.5: on 2026-11-29 a model on the wrong GPU answered every prompt with symbols.
    cfg = _cfg(staged=("tier0", "tier2"))
    monkeypatch.setattr(cfgmod, "load_ai_config", lambda *_a: cfg)
    monkeypatch.setattr(probe, "choose_tier", lambda **_kw: _choice(8.0))
    monkeypatch.setattr(llm, "LlamaClient", lambda **_kw: FakeClient({}))
    monkeypatch.setattr(FakeClient, "complete", lambda *_a, **_k: ("[]([]([]([]9{}", {}))
    out = tmp_path / "results"
    assert benchmark.main(["--out", str(out)]) == 1
    by = {r["tier"]: r for r in json.loads((out / "summary.json").read_text())["runs"]}
    assert not by["tier2"]["ok"] and "wrong or unreadable" in by["tier2"]["why"]
    assert by["tier2"]["tokens_per_second"] is None
