#!/usr/bin/env bash
# forensic-analyze with its output on exFAT, mounted as the image mounts OUTPUT (tasks 4C.1, 4A.6):
# a Quick run must finish with no module failed. exFAT holds no symlinks, owners or modes, so
# a step that makes a symlink, chown or FIFO in the run folder fails only there (the malware
# step did, on the first real long run, 2026-11-25).
set -euo pipefail
# shellcheck source=tests/functional/test_analyze_helpers.sh
source "$(dirname "${BASH_SOURCE[0]}")/test_analyze_helpers.sh"
analyze_require
require_cmd mkfs.exfat

img="$TEST_TMP/ntfs.img"
make_ntfs_fixture "$img"
before="$(sha256_of "$img")"
loop_ro "$img"
loop="$LOOP"

# OUTPUT as base/tasks/data_mounts.yml mounts it: owner and group from the mount, fmask/dmask.
# The group is the parse user's (airlock-parse on the image; the sandbox falls back to nobody).
out_img="$TEST_TMP/output.img"
truncate -s 256M "$out_img"
loop_rw "$out_img"
mkfs.exfat -L OUTPUT "$LOOP" >/dev/null
if getent passwd airlock-parse >/dev/null; then gid="$(id -g airlock-parse)"; else gid="$(id -g nobody)"; fi
uid=0
if getent passwd analyst >/dev/null; then uid="$(id -u analyst)"; fi
out="$TEST_TMP/output-exfat"
mkdir -p "$out"
mount -t exfat -o "rw,noexec,nosuid,nodev,uid=$uid,gid=$gid,fmask=0117,dmask=0007" "$LOOP" "$out"
# shellcheck disable=SC2317 # run by on_exit
_umount_out() { umount "$out"; }
on_exit _umount_out
if ln -s x "$out/.symlink-probe" 2>/dev/null; then
  skip "this exFAT driver accepts symlinks, so the test proves nothing here"
fi

analyze --target "$loop" --preset quick --output "$out" --case-id T-EXF --exhibit-id EX-1 \
  --reference-time 2026-11-15T00:00:00Z --reference-source "test clock" --write-blocker no
[[ "$RC" -eq 0 ]] || fail "quick run on exFAT output exited $RC: $OUT"
assert_not_contains "$OUT" "Operation not permitted" "no step hit an exFAT limit"
rd="$(run_dirs "$out" T-EXF | tail -n1)"
[[ -n "$rd" ]] || fail "no run folder"
failed="$(jq -r '[.modules[] | select(.status == "failed") | "\(.name): \(.message)"] | join("; ")' \
  "$rd/run.json")"
assert_eq "$failed" "" "no module failed"
assert_eq "$(jq -r '.modules[] | select(.name == "inventory") | .status' "$rd/run.json")" "ok" \
  "inventory module: $(jq -c '.modules[] | select(.name == "inventory")' "$rd/run.json")"
assert_eq "$(jq -r '.modules[] | select(.name == "malware") | .status' "$rd/run.json")" "ok" \
  "malware module"
assert_eq "$(jq -r .status "$rd/run.json")" "complete" "status"
(cd "$rd" && sha256sum --quiet -c outputs.sha256) || fail "sha256sum -c failed"
assert_eq "$(sha256_of "$img")" "$before" "fixture unchanged"
pass "quick run with exFAT output"
