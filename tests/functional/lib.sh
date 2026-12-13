#!/usr/bin/env bash
# Shared helpers for tests/functional/test_*.sh. Source this file.
# Exit codes: 0 pass, 1 fail, 77 skip.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export REPO_ROOT
PYLIB="$REPO_ROOT/ansible/roles/session_tools/files/pylib"
export PYLIB
BIN_DIR="$REPO_ROOT/ansible/roles/session_tools/files/bin"
export BIN_DIR
export PYTHONPATH="$PYLIB${PYTHONPATH:+:$PYTHONPATH}"

TEST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/airlock-test.XXXXXX")"
export TEST_TMP
_cleanup_fns=()
on_exit() { _cleanup_fns+=("$1"); }
_run_cleanup() {
  local fn
  for fn in "${_cleanup_fns[@]+"${_cleanup_fns[@]}"}"; do "$fn" || true; done
  rm -rf -- "$TEST_TMP"
}
trap _run_cleanup EXIT

# Sandbox every on-image path into the temp dir.
export AIRLOCK_OPT_DIR="$TEST_TMP/opt"
export AIRLOCK_ETC_DIR="$TEST_TMP/etc"
export AIRLOCK_STATE_DIR="$TEST_TMP/state"
export AIRLOCK_SESSION_DIR="$TEST_TMP/session"
export AIRLOCK_ASSETS_DIR="$TEST_TMP/assets"
export AIRLOCK_OUTPUT_DIR="$TEST_TMP/output"
mkdir -p "$AIRLOCK_OPT_DIR" "$AIRLOCK_ETC_DIR" "$AIRLOCK_STATE_DIR" "$AIRLOCK_SESSION_DIR" \
  "$AIRLOCK_ASSETS_DIR" "$AIRLOCK_OUTPUT_DIR"
# Never the system's own model server: on an image with a model staged, every report would be
# drafted on the CPU (minutes per run) and AI text would enter the results. Nothing listens on
# port 9. Tests that want a model start the stub (tests/fixtures/ai/lib-ai.sh), which sets both.
export AIRLOCK_LLAMA_URL="http://127.0.0.1:9" AIRLOCK_LLAMA_NO_START=1
# No "ask the database" window from a test run, even on a desktop (task 4H.13).
export AIRLOCK_NO_REVIEW_WINDOW=1

skip() { echo "skip: $*"; exit 77; }
fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "pass: ${*:-ok}"; exit 0; }

require_root() { [[ "$(id -u)" -eq 0 ]] || skip "needs root"; }
require_cmd() { local c; for c in "$@"; do command -v "$c" >/dev/null 2>&1 || skip "needs '$c'"; done; }
require_loop() { require_root; losetup -f >/dev/null 2>&1 || skip "needs a free loop device"; }

assert_eq() { [[ "$1" == "$2" ]] || fail "${3:-assert_eq}: expected '$2', got '$1'"; }
assert_ne() { [[ "$1" != "$2" ]] || fail "${3:-assert_ne}: did not expect '$2'"; }
assert_contains() { [[ "$1" == *"$2"* ]] || fail "${3:-assert_contains}: '$2' not found in output: $1"; }
assert_not_contains() { [[ "$1" != *"$2"* ]] || fail "${3:-assert_not_contains}: '$2' unexpectedly found"; }
assert_file() { [[ -f "$1" ]] || fail "${2:-assert_file}: missing file $1"; }
assert_no_file() { [[ ! -e "$1" ]] || fail "${2:-assert_no_file}: unexpected file $1"; }

# Run a command, capture combined output in $OUT and exit code in $RC; never aborts.
# shellcheck disable=SC2034 # OUT and RC are read by the sourcing test
run() {
  set +e
  OUT="$("$@" 2>&1)"
  RC=$?
  set -e
}

# Put stub executables first on PATH. Usage: stub NAME 'script body'
STUB_DIR="$TEST_TMP/stubs"
mkdir -p "$STUB_DIR"
export PATH="$STUB_DIR:$PATH"
stub() {
  local name="$1" body="$2"
  printf '#!/usr/bin/env bash\nset -euo pipefail\n%s\n' "$body" >"$STUB_DIR/$name"
  chmod +x "$STUB_DIR/$name"
}

sha256_of() { sha256sum -- "$1" | cut -d' ' -f1; }

# Stand-in for ClamAV's sigtool, first on PATH. Test .cvd fixtures are not signed by ClamAV,
# and the real sigtool (installed on the image and on some hosts) rightly rejects them. The
# stand-in prints "Verification OK." only for a --info=FILE whose content starts with
# $AIRLOCK_TEST_SIGTOOL_PREFIX (default "ClamAV-VDB:daily"), and fails every file while
# AIRLOCK_TEST_SIGTOOL_FAIL=1, so the vendor-signature failure path stays testable.
# Calls are appended to $TEST_TMP/sigtool.calls.
# Stand-in for cvdupdate's `cvd` (4A.3), so no test reaches ClamAV's servers: 'config set -c CFG
# -d DB ...' then 'update -c CFG' copies the files of folder $1 (the test's "CDN") into DB. Each
# call is logged to $TEST_TMP/cvd.log. Both fetchers run it instead of their pinned cvdupdate.
stub_cvdupdate() {
  cat >"$TEST_TMP/cvd" <<'PY'
#!/usr/bin/env python3
import json, os, shutil, sys
a = sys.argv[1:]
with open(os.environ["FAKE_CVD_LOG"], "a") as log:
    log.write(" ".join(a[:2]) + "\n")
cfg = a[a.index("-c") + 1]
if a[:2] == ["config", "set"]:
    json.dump({"db": a[a.index("-d") + 1]}, open(cfg, "w"))
elif a[0] == "update":
    db = json.load(open(cfg))["db"]
    os.makedirs(db, exist_ok=True)
    for name in os.listdir(os.environ["FAKE_CVD_SRC"]):
        shutil.copy(os.path.join(os.environ["FAKE_CVD_SRC"], name), db)
PY
  chmod +x "$TEST_TMP/cvd"
  export AIRLOCK_CVD_COMMAND="$TEST_TMP/cvd" FAKE_CVD_SRC="$1" FAKE_CVD_LOG="$TEST_TMP/cvd.log"
}

stub_sigtool() {
  # shellcheck disable=SC2016 # expands when the stub runs
  stub sigtool 'path=""
for a in "$@"; do case "$a" in --info=*) path="${a#--info=}" ;; esac; done
printf "sigtool %s\n" "$*" >>"'"$TEST_TMP"'/sigtool.calls"
printf "File: %s\nBuild time: 15 Nov 2026 00:00 +0000\nVersion: 1\n" "$path"
prefix="${AIRLOCK_TEST_SIGTOOL_PREFIX:-ClamAV-VDB:daily}"
if [[ "${AIRLOCK_TEST_SIGTOOL_FAIL:-0}" != 1 && -f "$path" ]] \
  && [[ "$(head -c "${#prefix}" -- "$path")" == "$prefix" ]]; then
  echo "Verification OK."
  exit 0
fi
echo "ERROR: Verification failed"
exit 1'
}
