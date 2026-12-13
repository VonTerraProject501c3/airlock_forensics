#!/usr/bin/env bash
# Task 4M.3: a tool whose output goes to a memory-backed folder (a memory-only run's pending
# folder) is charged for those pages by the kernel. With only its own memory limit, a copy
# larger than the limit ends the tool (hundreds of icat copies in the first full content run); with
# the folder's size given as ram_bytes the same copy succeeds, and the tool's own limit stays.
set -euo pipefail
# shellcheck source=tests/functional/test_analyze_helpers.sh
source "$(dirname "${BASH_SOURCE[0]}")/test_analyze_helpers.sh"
require_root
require_cmd python3 bwrap systemd-run mount umount

work="$TEST_TMP/ram"
mkdir -p "$work/out/pending"
chmod 755 "$TEST_TMP" "$work"
mount -t tmpfs -o size=256m,mode=0755,nosuid,nodev,noexec tmpfs "$work/out/pending"
# shellcheck disable=SC2317 # run by on_exit
_ram_umount() { umount --lazy "$work/out/pending" 2>/dev/null || true; }
on_exit _ram_umount

set +e
out="$(python3 - "$work" <<'PY'
import sys
from pathlib import Path

from forensic_analyze import sandbox as sb

work = Path(sys.argv[1])
box = sb.Sandbox(method="bwrap")
if not sb._bwrap_works("bwrap") or not box.cgroup:
    print("SKIP no bwrap with a memory group here")
    sys.exit(0)
outdir = work / "out"
size = 160 * 1024**2
tool = ["/usr/bin/head", "-c", str(size), "/dev/zero"]
for name, extra in (("own_limit_only", 0), ("with_ram_bytes", 256 * 1024**2)):
    dest = outdir / "pending" / name
    cp, rec = box.run(
        tool, workdir=outdir, memory_bytes=64 * 1024**2, stdout_path=dest, ram_bytes=extra
    )
    whole = dest.stat().st_size == size
    print(f"{name} rc={cp.returncode} whole={whole} limits={rec.limits}")
    dest.unlink()
PY
)"
rc=$?
set -e
[[ "$rc" -eq 0 ]] || fail "harness failed: $out"
[[ "$out" != SKIP* ]] || skip "${out#SKIP }"
while IFS= read -r line; do printf '  %s\n' "$line"; done <<<"$out"
assert_not_contains "$out" "own_limit_only rc=0 whole=True" "a copy larger than the tool's own limit is stopped"
assert_contains "$out" "with_ram_bytes rc=0 whole=True" "the same copy succeeds with room for the memory folder"
assert_contains "$out" "'ram_bytes': 268435456" "the room is recorded with the limits"
pass "a copy into a memory-backed folder needs, and gets, room in the tool's memory group"
