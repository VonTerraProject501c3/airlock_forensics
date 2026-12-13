#!/usr/bin/env bash
# Carve levels index and chosen in a real run (task 4H.6): a FAT32 volume with two deleted
# pictures, on a read-only loop device, carved by the real PhotoRec in the parser sandbox.
# Level index must list each find with its hashes and sectors and leave none of them on the
# output drive; level chosen must write the picked kind out again, checked against its hash.
# Then carving as a follow-up to a finished run (task 4H.7): a find of the index kept later by
# its id, a run that was not carved carved later, and another target refused.
set -euo pipefail
# shellcheck source=tests/functional/test_analyze_helpers.sh
source "$(dirname "${BASH_SOURCE[0]}")/test_analyze_helpers.sh"

[[ -x "$FA" ]] || skip "forensic-analyze is not present yet ($FA)"
analyze_require
require_cmd python3 jq photorec mkfs.vfat mcopy mdel
unset AIRLOCK_EXTRA_MODULES

img="$TEST_TMP/fat.img"
truncate -s 64M "$img"
mkfs.vfat -F 32 -s 1 "$img" >/dev/null
# Neutral pictures: plain colours from the unit fixture's generator.
python3 -c '
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[2])
from test_parsers_ntfs_fixture import png_bytes
for name, colour in (("live", (200, 40, 40)), ("gone", (40, 200, 40)), ("twin", (200, 200, 40))):
    (Path(sys.argv[1]) / f"{name}.png").write_bytes(png_bytes(color=colour))
' "$TEST_TMP" "$REPO_ROOT/tests/unit" || fail "could not make the pictures"
for name in live gone twin; do
  mcopy -i "$img" "$TEST_TMP/$name.png" "::$name.png"
done
# Deleted, and the directory entries cleared, so only carving finds them.
mdel -i "$img" ::gone.png ::twin.png
python3 - "$img" <<'PY'
import sys
with open(sys.argv[1], "r+b") as fh:
    data = fh.read(4 * 1024 * 1024)
    at = 0
    while (at := data.find(b"\xe5", at)) >= 0:
        if data[at + 8 : at + 11] == b"PNG" and at % 32 == 0:
            fh.seek(at)
            fh.write(bytes(32))
        at += 1
PY
gone="$(sha256_of "$TEST_TMP/gone.png")"
twin="$(sha256_of "$TEST_TMP/twin.png")"
live="$(sha256_of "$TEST_TMP/live.png")"
before="$(sha256_of "$img")"
loop_ro "$img"
out="$AIRLOCK_OUTPUT_DIR"
common=(--target "$LOOP" --preset quick --output "$out" --reference-time 2026-11-15T00:00:00Z
  --reference-source "test clock" --write-blocker no)

# ----- level index -----
analyze "${common[@]}" --case-id T-IDX --carve-level index
[[ "$RC" -eq 0 ]] || fail "index run exited $RC: $OUT"
rd="$(run_dirs "$out" T-IDX | tail -n1)"
f="$rd/findings.jsonl"
idx="$rd/modules/carve/carve-index.jsonl"
mod="$(jq -c '.modules[] | select(.name=="carve")' "$rd/run.json")"
assert_eq "$(jq -r .status <<<"$mod")" "ok" "carve module: $mod"
assert_eq "$(jq -r .details.level <<<"$mod")" "index" "level in run.json"
assert_eq "$(jq -r '.plan.carve' "$rd/run.json")" "index" "plan"
assert_eq "$(jq -r '.details.volumes[0] | "\(.method) \(.scope)"' <<<"$mod")" \
  "in_place free_space" "carved in place, free space only"
assert_file "$idx"
for h in "$gone" "$twin"; do
  assert_eq "$(jq -r --arg h "$h" 'select(.sha256==$h) | "\(.family) \(.kept) \(.partial)"' "$idx")" \
    "images false false" "find $h listed"
  assert_eq "$(jq -r --arg h "$h" 'select(.artifact_type=="carved_index_entry" and .sha256==$h)
    | .parser' "$f")" "photorec" "row for find $h"
done
assert_eq "$(jq -r --arg h "$live" 'select(.sha256==$h) | .id' "$idx")" "" "the live file is not carved"
# The sectors recorded for a find hold exactly its bytes on the target.
read -r first last size < <(jq -r --arg h "$gone" 'select(.sha256==$h) |
  "\(.sector_ranges[0][0]) \(.sector_ranges[0][1]) \(.size_bytes)"' "$idx")
assert_eq "$(dd if="$img" bs=512 skip="$first" count=$((last - first + 1)) status=none |
  head -c "$size" | sha256sum | cut -d' ' -f1)" "$gone" "recorded sectors hold the find"
# Nothing found stays on the output drive, and nothing is listed as a carved file.
left="$(find "$rd/modules/carve" -type f \( -name '*.png' -o -name '*.bmp' -o -name '*.jpg' \) | wc -l)"
assert_eq "$left" "0" "no carved file left at level index"
assert_eq "$(jq -r 'select(.artifact_type=="carved_file") | .finding_id' "$f")" "" "no carved_file rows"
assert_eq "$(wc -c <"$rd/modules/carve/carved.jsonl")" "0" "carved.jsonl is empty"
# The carver ran sandboxed, with the size limit recorded.
assert_eq "$(jq -r '[.tools[] | select(.module=="carve" and .sandbox.method=="unsandboxed")] |
  length' "$rd/run.json")" "0" "carve tools sandboxed"
(cd "$rd" && sha256sum --quiet -c outputs.sha256) || fail "sha256sum -c failed (index)"

# ----- level chosen -----
# Kept finds are screened like any carved file. The stand-in classifier gives neutral scores,
# so the picture stays; with no classifier it would be deleted unseen (plan 4B.17).
export AIRLOCK_SCREEN_BACKEND="stub:$REPO_ROOT/tests/fixtures/ai/stub-scores.json"
analyze "${common[@]}" --case-id T-CHO --carve-level chosen --carve-pick images
[[ "$RC" -eq 0 ]] || fail "chosen run exited $RC: $OUT"
rd="$(run_dirs "$out" T-CHO | tail -n1)"
f="$rd/findings.jsonl"
idx="$rd/modules/carve/carve-index.jsonl"
assert_eq "$(jq -r '.modules[] | select(.name=="carve") | "\(.status) \(.details.picked[0])"' \
  "$rd/run.json")" "ok images" "carve module (chosen)"
assert_eq "$(jq -r '.config.carve_pick[0]' "$rd/run.json")" "images" "pick in the run configuration"
id="$(jq -r --arg h "$gone" 'select(.sha256==$h and .kept==true) | .id' "$idx")"
[[ -n "$id" ]] || fail "the picked find is not marked kept: $(cat "$idx")"
kept="$rd/modules/carve/carved/v0/chosen/$id.png"
assert_file "$kept"
assert_eq "$(sha256_of "$kept")" "$gone" "the chosen find is the deleted picture, byte for byte"
assert_eq "$(jq -r --arg h "$gone" 'select(.artifact_type=="carved_file" and .sha256==$h) | .path' \
  "$f")" "/modules/carve/carved/v0/chosen/$id.png" "carved_file row"
assert_eq "$(jq -r --arg h "$gone" 'select(.sha256==$h) | .carve_id' "$rd/modules/carve/carved.jsonl")" \
  "$id" "carved.jsonl names the index entry"
# Only the chosen folder holds carved files: the carver's own copies were deleted.
assert_eq "$(find "$rd/modules/carve/carved" -type f -name '*.png' -not -path '*/chosen/*' | wc -l)" \
  "0" "no copy outside the chosen folder"
(cd "$rd" && sha256sum --quiet -c outputs.sha256) || fail "sha256sum -c failed (chosen)"

# ----- carving as a follow-up to a finished run (task 4H.7) -----
# The index run above kept nothing. One of its finds is kept now, by its id, from the same
# read-only target: the carver does not run again, the earlier rows keep their ids, and the
# run is signed again with the earlier signed list kept beside the new one.
rd="$(run_dirs "$out" T-IDX | tail -n1)"
f="$rd/findings.jsonl"
idx="$rd/modules/carve/carve-index.jsonl"
id="$(jq -r --arg h "$twin" 'select(.sha256==$h) | .id' "$idx")"
jq -c '[.finding_id, .artifact_type, .sha256]' "$f" >"$TEST_TMP/rows.before"
tools_before="$(jq '[.tools[] | select(.argv[0]=="photorec")] | length' "$rd/run.json")"
run "$FA" --carve "$rd" --carve-id "$id" --yes
[[ "$RC" -eq 0 ]] || fail "--carve --carve-id exited $RC: $OUT"
kept="$rd/modules/carve/carved/v0/chosen/$id.png"
assert_file "$kept"
assert_eq "$(sha256_of "$kept")" "$twin" "the find kept later is the deleted picture"
assert_eq "$(jq -r --arg h "$twin" 'select(.artifact_type=="carved_file" and .sha256==$h) | .path' \
  "$f")" "/modules/carve/carved/v0/chosen/$id.png" "carved_file row added"
jq -c '[.finding_id, .artifact_type, .sha256]' "$f" | head -n "$(wc -l <"$TEST_TMP/rows.before")" \
  >"$TEST_TMP/rows.after"
cmp -s "$TEST_TMP/rows.before" "$TEST_TMP/rows.after" || fail "earlier rows changed"
assert_eq "$(jq -r --arg h "$twin" 'select(.sha256==$h) | .kept' "$idx")" "true" "index marks it kept"
assert_eq "$(jq -r --arg h "$gone" 'select(.sha256==$h) | .kept' "$idx")" "false" "the other is not"
assert_eq "$(jq -r '.followups[0] | "\(.kind) \(.status) \(.target_check.method) \(.ids[0])"' \
  "$rd/run.json")" "carve ok serial_size_sample $id" "follow-up recorded"
assert_eq "$(jq -r '.followups[0].write_requests.write_requests' "$rd/run.json")" "0" \
  "no write request reached the target in the follow-up"
assert_eq "$(jq '[.tools[] | select(.argv[0]=="photorec")] | length' "$rd/run.json")" \
  "$tools_before" "the carver did not run again"
assert_eq "$(jq -r .status "$rd/run.json")" "complete" "the run stays complete"
assert_file "$rd/outputs.sha256.prev-1"
run "$FA" --verify "$rd"
[[ "$RC" -eq 0 ]] || fail "--verify after the follow-up: $OUT"

# A run that was not carved at all is carved later, at a level named then.
analyze "${common[@]}" --case-id T-LATER
[[ "$RC" -eq 0 ]] || fail "run without carving exited $RC: $OUT"
rd="$(run_dirs "$out" T-LATER | tail -n1)"
assert_eq "$(jq -r '[.modules[] | select(.name=="carve")] | length' "$rd/run.json")" "0" "not carved"
rows="$(wc -l <"$rd/findings.jsonl")"
run "$FA" --carve "$rd" --carve-level chosen --carve-pick images --yes
[[ "$RC" -eq 0 ]] || fail "--carve on a run that was not carved exited $RC: $OUT"
assert_eq "$(jq -r '.modules[] | select(.name=="carve") | "\(.status) \(.details.level)"' \
  "$rd/run.json")" "ok chosen" "carve module added"
assert_eq "$(jq -r '.config.carve' "$rd/run.json")" "no" "the run's own configuration is kept"
for h in "$gone" "$twin"; do
  assert_eq "$(jq -r --arg h "$h" 'select(.artifact_type=="carved_file" and .sha256==$h) |
    .category' "$rd/findings.jsonl")" "carve" "find $h kept by the follow-up"
done
[[ "$(wc -l <"$rd/findings.jsonl")" -gt "$rows" ]] || fail "no rows were added"
run "$FA" --verify "$rd"
[[ "$RC" -eq 0 ]] || fail "--verify after carving later: $OUT"

# Another drive in its place is refused, and the run folder is left as it was.
other="$TEST_TMP/other.img"
cp "$img" "$other"
printf 'X' | dd of="$other" bs=1 seek=100 conv=notrunc status=none
sum_before="$(sha256_of "$rd/run.json")"
jq --arg t "$other" '.config.target=$t' "$rd/run.json" >"$TEST_TMP/run.json.other"
rd2="$TEST_TMP/out2/cases/T-OTHER/$(basename "$rd")"
mkdir -p "$(dirname "$rd2")"
cp -a "$rd" "$rd2"
cp "$TEST_TMP/run.json.other" "$rd2/run.json"
run "$FA" --carve "$rd2" --carve-pick images --force --yes
[[ "$RC" -ne 0 ]] || fail "a different target was accepted: $OUT"
assert_contains "$OUT" "not the one this run was made from" "refusal names the reason"
cmp -s "$TEST_TMP/run.json.other" "$rd2/run.json" || fail "a refused follow-up changed run.json"
assert_eq "$(sha256_of "$rd/run.json")" "$sum_before" "the run itself is untouched"

unset AIRLOCK_SCREEN_BACKEND

# ----- chosen without a kind is a usage error, before anything runs -----
analyze "${common[@]}" --case-id T-NOP --carve-level chosen
assert_eq "$RC" 2 "chosen without --carve-pick: $OUT"
assert_contains "$OUT" "--carve-pick" "the message names the flag"

assert_eq "$(sha256_of "$img")" "$before" "fixture unchanged"
pass "carve levels index and chosen, and carving later: finds listed, checked, kept, re-signed"
