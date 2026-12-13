#!/usr/bin/env bash
# Task 4M.8: the real speech-to-text runner works in the parser sandbox, with the limits the
# audio and video steps give it. A neutral video's sine track is taken out as the video step
# does (airlock_ai.video.extract_audio) and transcribed (airlock_ai.audio.transcribe) through
# airlock_ai.tools.sandbox_runner; the transcript may be empty (a tone has no words), but the
# runner must not report an error. A video with no sound gives no audio and no error.
#
# Needs the /opt/whisper venv and the staged speech model: run it on the image with
# --guest-env AIRLOCK_TEST_WHISPER_DIR=/srv/airlock/assets/files/models/faster-whisper-small.
set -euo pipefail
# shellcheck source=tests/functional/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
# shellcheck source=tests/fixtures/ai/lib-ai.sh
source "$REPO_ROOT/tests/fixtures/ai/lib-ai.sh"
require_cmd ffmpeg python3

[[ -x /opt/whisper/bin/python ]] || skip "needs the speech venv (/opt/whisper)"
[[ -f "${AIRLOCK_TEST_WHISPER_DIR:-}/model.bin" ]] ||
  skip "needs the staged speech model (AIRLOCK_TEST_WHISPER_DIR)"
[[ "$(id -u)" -eq 0 ]] || skip "needs root (the sandbox runs the tool as the parse user)"

model="$AIRLOCK_ASSETS_DIR/files/models/faster-whisper-small"
mkdir -p "$model"
cp "$AIRLOCK_TEST_WHISPER_DIR"/* "$model/"
work="$TEST_TMP/in"
mkdir -p "$work"
make_neutral_video "$work/tone.mp4"
ffmpeg -nostdin -loglevel error -y -loop 1 -t 2 -i "$AI_FIX/neutral/landscape.png" \
  -r 10 -c:v libx264 -pix_fmt yuv420p "$work/silent.mp4"
chmod -R a+rX "$TEST_TMP"

run python3 - "$work" "$TEST_TMP/ai-work" <<'PY'
import os, sys
from pathlib import Path
sys.path.insert(0, os.environ["PYLIB"])
from airlock_ai import audio, video
from airlock_ai.tools import sandbox_runner

work, scratch = Path(sys.argv[1]), Path(sys.argv[2])
run_tool = sandbox_runner(scratch)
print("cpus", os.cpu_count())
print("silent", video.extract_audio(work / "silent.mp4", scratch / "silent.wav", run_tool))
wav = video.extract_audio(work / "tone.mp4", scratch / "tone.wav", run_tool)
print("tone wav", wav is not None)
tr = audio.transcribe(wav, run_tool, scratch)
print("error", repr(tr.error))
print("duration", tr.duration, "segments", len(tr.segments), "model", tr.model_sha256[:12])
PY
echo "$OUT"
assert_eq "$RC" "0" "runner script: $OUT"
assert_contains "$OUT" "silent None" "a video with no sound gives no audio"
assert_contains "$OUT" "tone wav True" "the tone track is taken out"
assert_contains "$OUT" "error ''" "the speech runner reports no error"
assert_not_contains "$OUT" "duration 0.0 " "the runner read the audio"
pass "speech runner: a tone is transcribed in the sandbox without an error; no sound, no audio"
