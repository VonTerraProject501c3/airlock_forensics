"""Task 4M.4: the whole-video description is bounded.

``llama-mtmd-cli`` keeps every frame it samples in memory, samples four a second and reserves
the model's whole trained context unless told otherwise; on a long video it took the machine's
memory. The call now carries a context size, a frame rate from the probed length, a token
limit per frame and a memory group limit. The tool itself is not run here.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from airlock_ai import config as cfgmod
from airlock_ai import video as aivideo

GIB = 1024**3


def _describer(tmp_path: Path) -> SimpleNamespace:
    cfg = {"llama": {"prefix": str(tmp_path / "llama"), "ctx_size": 8192}}
    return SimpleNamespace(
        cfg=cfg,
        prompt=lambda pid: cfgmod.Prompt(pid, "Describe the video.", "p" * 64, ""),
        settings_sha256="s" * 64,
        seed=42,
        max_tokens=384,
        tier="tier0",
        recall=lambda *a, **k: None,
        remember=lambda key, res: res,
    )


def _choice(tmp_path: Path) -> dict[str, Any]:
    models = tmp_path / "models"
    models.mkdir()
    (models / "m.gguf").write_bytes(b"m" * 1000)
    (models / "mm.gguf").write_bytes(b"p" * 500)
    return {
        "tier": "tier0",
        "n_gpu_layers": 0,
        "models": [
            {"role": "model", "path": str(models / "m.gguf")},
            {"role": "mmproj", "path": str(models / "mm.gguf")},
        ],
    }


def _run(tmp_path: Path, probed: aivideo.Probe) -> tuple[Any, list[tuple[list[str], dict]]]:
    calls: list[tuple[list[str], dict]] = []

    def run_tool(argv, **kw):
        calls.append((list(argv), kw))
        return subprocess.CompletedProcess(argv, 0, "A clip of hills under a sun.\n", "")

    res = aivideo.describe_video(
        tmp_path / "v.mp4",
        "a" * 64,
        run_tool,
        _describer(tmp_path),
        tmp_path / "work",
        choice=_choice(tmp_path),
        probed=probed,
    )
    return res, calls


def test_the_frame_rate_gives_a_fixed_number_of_frames_whatever_the_length() -> None:
    assert aivideo.describe_fps(4) == 1.0  # a short clip: one frame a second, not four
    assert aivideo.describe_fps(16) == 1.0
    for seconds in (60, 3600, 6 * 3600):
        frames = aivideo.describe_fps(seconds) * seconds
        assert frames == pytest.approx(aivideo.DESCRIBE_FRAMES)
    # The frames fit the context with room for the prompt, the timestamps and the answer.
    ctx = cfgmod.DEFAULT_AI_CONFIG["llama"]["ctx_size"]
    reply = cfgmod.DEFAULT_AI_CONFIG["llama"]["max_tokens"]
    assert (aivideo.DESCRIBE_FRAMES + 1) * aivideo.DESCRIBE_FRAME_TOKENS + reply <= ctx * 3 // 4


def test_the_memory_limit_is_the_model_plus_working_room_and_never_most_of_the_machine(
    tmp_path: Path,
) -> None:
    model, mmproj = tmp_path / "m.gguf", tmp_path / "mm.gguf"
    model.write_bytes(b"m" * 1000)
    mmproj.write_bytes(b"p" * 500)
    args = (str(model), str(mmproj))
    work = aivideo.DESCRIBE_WORK_BYTES
    assert aivideo.describe_memory_bytes(*args, mem_total=64 * GIB) == work + 1500
    assert aivideo.describe_memory_bytes(*args, mem_total=8 * GIB) == 6 * GIB
    assert aivideo.describe_memory_bytes(*args, mem_total=2 * GIB) == aivideo.DESCRIBE_MIN_BYTES
    assert aivideo.describe_memory_bytes("/nonexistent", "/nonexistent", mem_total=0) == work


def test_the_call_is_given_a_context_size_a_frame_rate_and_a_memory_limit(
    airlock_env: Path, tmp_path: Path
) -> None:
    res, calls = _run(tmp_path, aivideo.Probe(duration_s=3600.0, video_streams=[0]))
    assert res.status == "described" and res.description == "A clip of hills under a sun."
    assert len(calls) == 1
    argv, kw = calls[0]
    assert argv[argv.index("-c") + 1] == "8192"
    assert argv[argv.index("--image-max-tokens") + 1] == str(aivideo.DESCRIBE_FRAME_TOKENS)
    fps = float(argv[argv.index("--video-fps") + 1])
    assert fps * 3600 == pytest.approx(aivideo.DESCRIBE_FRAMES, rel=1e-3)
    # A real limit for the memory group: the model files plus working room.
    assert kw["memory_bytes"] == aivideo.describe_memory_bytes(
        argv[argv.index("-m") + 1], argv[argv.index("--mmproj") + 1]
    )
    assert kw["memory_bytes"] <= aivideo.DESCRIBE_WORK_BYTES + 1500
    # The settings are part of the answer's memory key, so an answer made without them is
    # not reused.
    assert str(aivideo.DESCRIBE_FRAMES) in aivideo.MTMD_KEY
    assert str(aivideo.DESCRIBE_FRAME_TOKENS) in aivideo.MTMD_KEY


@pytest.mark.parametrize("duration", [None, 0.0])
def test_a_video_of_unknown_length_is_not_described(
    airlock_env: Path, tmp_path: Path, duration: float | None
) -> None:
    res, calls = _run(tmp_path, aivideo.Probe(duration_s=duration, video_streams=[0]))
    assert calls == []
    assert res.status == "error" and "length is unknown" in res.detail
