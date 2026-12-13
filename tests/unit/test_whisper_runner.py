"""Task 4M.8: the speech runner reads the WAV itself and gives faster-whisper samples, never a
path (faster-whisper 1.2.1 opens a path through PyAV with an argument the pinned PyAV no longer
has, so every transcription on the image failed with a TypeError). The faster-whisper module
here is a stand-in; the real one runs in tests/functional/test_speech_runner.sh on the image."""

from __future__ import annotations

import shutil
import sys
import types
import wave
from pathlib import Path
from typing import Any, ClassVar

import pytest

np = pytest.importorskip("numpy")

from airlock_ai import audio as aiaudio  # noqa: E402
from airlock_ai import whisper_runner  # noqa: E402


class _Seg:
    def __init__(self, start: float, end: float, text: str) -> None:
        self.start, self.end, self.text = start, end, text


class _Model:
    seen: ClassVar[list[Any]] = []
    asked: ClassVar[dict[str, Any]] = {}

    def __init__(self, model_dir: str, **kw: Any) -> None:
        assert kw["device"] == "cpu" and kw["local_files_only"] is True

    def transcribe(self, audio: Any, **kw: Any) -> tuple[list[_Seg], Any]:
        if not isinstance(audio, np.ndarray):  # what faster-whisper 1.2.1 hands to PyAV
            raise TypeError("open() got an unexpected keyword argument 'metadata_errors'")
        _Model.seen.append(audio)
        _Model.asked = dict(kw)
        info = types.SimpleNamespace(
            language="en", language_probability=0.5, duration=len(audio) / 16000
        )
        return [_Seg(0.0, 1.0, " A tone. ")], info


@pytest.fixture
def fake_whisper(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    mod = types.ModuleType("faster_whisper")
    mod.WhisperModel = _Model  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "faster_whisper", mod)
    _Model.seen = []
    model_dir = tmp_path / "model"
    model_dir.mkdir()
    (model_dir / "model.bin").write_bytes(b"ct2")
    return model_dir


def _wav(path: Path, samples: list[int], *, channels: int = 1, rate: int = 16000) -> Path:
    with wave.open(str(path), "wb") as w:
        w.setnchannels(channels)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(np.asarray(samples, dtype="<i2").tobytes())
    return path


def test_the_runner_gives_faster_whisper_samples(fake_whisper: Path, tmp_path: Path):
    wav = _wav(tmp_path / "a.wav", [0, 16384, -32768, 32767] * 4000)
    out = whisper_runner.run({"audio": str(wav), "model_dir": str(fake_whisper)})
    assert "fatal" not in out, out
    assert out["segments"] == [{"start": 0.0, "end": 1.0, "text": "A tone."}]
    assert out["duration"] == 1.0
    (samples,) = _Model.seen
    assert samples.dtype == np.float32 and len(samples) == 16000
    assert samples[:4].tolist() == [0.0, 0.5, -1.0, 32767 / 32768]
    # Task 4N.11: stretches with no speech are not given to the model.
    assert _Model.asked["vad_filter"] is True and _Model.asked["beam_size"] == 1


def test_another_wav_format_is_refused(fake_whisper: Path, tmp_path: Path):
    wav = _wav(tmp_path / "b.wav", [0] * 800, channels=2, rate=44100)
    out = whisper_runner.run({"audio": str(wav), "model_dir": str(fake_whisper)})
    assert out["fatal"].startswith("ValueError: expected a 16 kHz mono 16-bit WAV, got 2 channels")


@pytest.mark.skipif(shutil.which("ffmpeg") is None, reason="needs ffmpeg")
def test_the_wav_the_steps_make_can_be_read(fake_whisper: Path, tmp_path: Path):
    """The exact ffmpeg call of airlock_ai.audio.to_wav, from a sine in an MP4 container."""
    src = tmp_path / "tone.m4a"
    import subprocess  # noqa: PLC0415

    subprocess.run(
        ["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-f", "lavfi", "-t", "2", "-i",
         "sine=frequency=300:sample_rate=44100", "-c:a", "aac", str(src)],
        check=True,
    )  # fmt: skip

    def run_tool(argv: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.run(argv, capture_output=True, text=True, check=False)

    wav = aiaudio.to_wav(src, tmp_path / "work" / "tone.wav", run_tool)
    out = whisper_runner.run({"audio": str(wav), "model_dir": str(fake_whisper)})
    assert "fatal" not in out, out
    assert 1.9 < out["duration"] < 2.2
