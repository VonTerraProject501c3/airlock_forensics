#!/usr/bin/env bash
# forensic-analyze end to end (tasks 4C.1, 4C.16, 4C.17, 4C.18, 4C.20, 4C.25, 2B.17, 3A.5, 3A.9):
# a non-interactive Quick run against an NTFS fixture on a read-only loop device must produce
# run.json, findings.jsonl, and outputs.sha256 with a valid signature; leave the fixture hash
# unchanged with zero write requests; replay with --config must give the same module plan; an
# exFAT target must skip the NTFS-only module with a reason; tampering must fail --verify.
set -euo pipefail
# shellcheck source=tests/functional/test_analyze_helpers.sh
source "$(dirname "${BASH_SOURCE[0]}")/test_analyze_helpers.sh"
analyze_require

img="$TEST_TMP/ntfs.img"
make_ntfs_fixture "$img"
before="$(sha256_of "$img")"
loop_ro "$img"
loop="$LOOP"
write_test_modules "$TEST_TMP/mods"
out="$AIRLOCK_OUTPUT_DIR"

# 1. Quick run, every value from flags.
analyze --target "$loop" --preset quick --output "$out" --case-id T-1 --exhibit-id EX-1 \
  --reference-time 2026-11-15T00:00:00Z --reference-source "test clock" --write-blocker no
[[ "$RC" -eq 0 ]] || fail "quick run exited $RC: $OUT"
assert_contains "$OUT" "Read-directly mode" "direct-mode warning shown"
# A drive read directly is hashed once, after the analysis, and the results come first.
assert_not_contains "$OUT" "again to show nothing changed" "no second hash by default"
ready_line="$(grep -n "Results are ready to read" <<<"$OUT" | cut -d: -f1 | head -n1)"
hash_line="$(grep -n "^Hashing" <<<"$OUT" | cut -d: -f1 | head -n1)"
[[ -n "$ready_line" && -n "$hash_line" ]] || fail "results or hash line missing: $OUT"
((ready_line < hash_line)) || fail "results were not offered before the hash: $OUT"
rd="$(run_dirs "$out" T-1 | tail -n1)"
[[ -n "$rd" ]] || fail "no run folder"
assert_file "$rd/run.json"
assert_file "$rd/findings.jsonl"
assert_file "$rd/outputs.sha256"
assert_file "$rd/outputs.sha256.sig"
[[ "$(basename "$rd")" =~ ^R-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{6}$ ]] || fail "bad run id $(basename "$rd")"
assert_eq "$(jq -r .status "$rd/run.json")" "complete" "status"
assert_eq "$(jq -r '.volumes[0].role' "$rd/run.json")" "storage" \
  "NTFS fixture is a storage volume ($(jq -c '.volumes' "$rd/run.json"))"
assert_eq "$(jq -r .hashes.before "$rd/run.json")" "null" "no before hash by default"
assert_eq "$(jq -r .hashes.after.sha256 "$rd/run.json")" "$before" "the one hash recorded"
assert_eq "$(jq -r .hashes.passes "$rd/run.json")" "1" "one hash pass"
# Task 4I.11: the estimate per step, recorded before the run and again after the file list.
assert_eq "$(jq -r '.estimate.steps[-1].step' "$rd/run.json")" "closing hash" "estimate recorded"
assert_eq "$(jq -r '.estimate_after_file_list.counts.source' "$rd/run.json")" "this run" \
  "content steps estimated again from this run's file list"
assert_eq "$(jq -r .hashes.match "$rd/run.json")" "null" "nothing to compare"
assert_eq "$(jq -r --arg h "$before" '[.[] | select(.evidence_sha256 != $h)] | length' \
  --slurp "$rd/findings.jsonl")" "0" "every finding carries the drive's hash"
assert_eq "$(jq -r .write_requests_total "$rd/run.json")" "0" "write requests"
assert_eq "$(jq -r .write_requests.target.method "$rd/run.json")" "block_stat" "tracer method"
assert_eq "$(jq -r .integrity.ok "$rd/run.json")" "true" "integrity"
assert_eq "$(jq -r .case.examiner "$rd/run.json")" "Test Examiner" "examiner"
assert_eq "$(jq -r .case.exhibit_id "$rd/run.json")" "EX-1" "exhibit"
assert_eq "$(jq -r .authority_ack.acknowledged "$rd/run.json")" "true" "authority ack"
assert_eq "$(jq -r .write_blocker.in_use "$rd/run.json")" "no" "blocker answer"
assert_eq "$(jq -r .clock.reference_source "$rd/run.json")" "test clock" "clock source"
[[ "$(jq -r .clock.clock_offset_seconds "$rd/run.json")" != "null" ]] || fail "no clock offset"
assert_eq "$(jq -r .clock.system_time_changed "$rd/run.json")" "false" "system time untouched"
assert_eq "$(jq -r .mode_record.mode "$rd/run.json")" "direct" "mode record"
assert_ne "$(jq -r .sandbox.method "$rd/run.json")" "null" "sandbox method recorded"
assert_eq "$(jq -r '.summary.modules | length > 0' "$rd/run.json")" "true" "summary for report"
assert_eq "$(jq -r '.handle.method' "$rd/run.json")" "ro_loop" "read-only handle"
[[ "$(jq -r '.tools | length' "$rd/run.json")" -gt 0 ]] || fail "no tool records"
# A tool that is not installed is still recorded (return code 127) but has no binary to hash.
nohash='[.tools[] | select(.binary_sha256 == "" and .error != "not installed")]'
assert_eq "$(jq -r "$nohash | length" "$rd/run.json")" "0" \
  "every tool that ran has a binary hash: $(jq -c "$nohash | map({module, error})" "$rd/run.json")"
assert_eq "$(jq -r '[.tools[] | select(.error == "not installed" and .returncode != 127)] | length' \
  "$rd/run.json")" "0" "a tool that is not installed is recorded with return code 127"
inv_status="$(jq -r '.modules[] | select(.name == "inventory") | .status' "$rd/run.json")"
assert_eq "$inv_status" "ok" "inventory module"
if [[ -f "$rd/modules/inventory/fls-v0.txt" ]]; then
  assert_contains "$(cat "$rd/findings.jsonl")" "Docs/keep.txt" "live file listed"
  assert_contains "$(head -n1 "$rd/findings.jsonl")" '"finding_id":"F-000001"' "finding ids"
fi
assert_eq "$(sha256_of "$img")" "$before" "fixture unchanged"

# 2. Signature and hashes verify, by hand and with --verify.
(cd "$rd" && sha256sum --quiet -c outputs.sha256) || fail "sha256sum -c failed"
openssl pkeyutl -verify -pubin -inkey "$rd/outputs.sha256.pub.pem" -rawin \
  -in "$rd/outputs.sha256" -sigfile "$rd/outputs.sha256.sig" >/dev/null || fail "signature"
run "$FA" --verify "$rd"
[[ "$RC" -eq 0 ]] || fail "--verify on a clean run: $OUT"
# The private key lives on the root filesystem, never on the output drive.
key="$AIRLOCK_STATE_DIR/signing/$(cat "$out/.airlock/signing/key-id")/key.pem"
assert_file "$key"
assert_no_file "$out/.airlock/signing/key.pem"
assert_eq "$(stat -c %a "$key")" "600" "key mode"

# 2b. --hash-before: hashed before and after, and the two compared.
analyze --target "$loop" --preset quick --output "$out" --case-id T-HB --exhibit-id EX-1 \
  --reference-time 2026-11-15T00:00:00Z --reference-source "test clock" --write-blocker no \
  --hash-before
[[ "$RC" -eq 0 ]] || fail "--hash-before run exited $RC: $OUT"
assert_contains "$OUT" "again to show nothing changed" "the second hash is announced"
rdh="$(run_dirs "$out" T-HB | tail -n1)"
assert_eq "$(jq -r .hashes.before.sha256 "$rdh/run.json")" "$before" "before hash recorded"
assert_eq "$(jq -r .hashes.after.sha256 "$rdh/run.json")" "$before" "after hash recorded"
assert_eq "$(jq -r .hashes.match "$rdh/run.json")" "true" "hashes match"
assert_eq "$(jq -r .config.hash_before "$rdh/run.json")" "true" "recorded for replay"

# 3. Replay with --config gives the same module plan.
analyze --config "$rd/run.json" --reference-time 2026-11-15T00:00:00Z
[[ "$RC" -eq 0 ]] || fail "replay exited $RC: $OUT"
rd2="$(run_dirs "$out" T-1 | grep -v "$(basename "$rd")" | tail -n1)"
[[ -n "$rd2" ]] || fail "no replay run folder"
assert_eq "$(jq -c .plan.planned "$rd2/run.json")" "$(jq -c .plan.planned "$rd/run.json")" "plan"
assert_eq "$(jq -c .config "$rd2/run.json")" "$(jq -c .config "$rd/run.json")" "config replayed"
strip='del(.run_id, .finding_id)'
assert_eq "$(jq -c "$strip" "$rd2/findings.jsonl" | sha256sum)" \
  "$(jq -c "$strip" "$rd/findings.jsonl" | sha256sum)" "same findings apart from run id"

# 4. Purge exported copies after the run: findings stay, copies go, outputs re-signed.
if [[ -f "$rd2/modules/inventory/fls-v0.txt" ]]; then
  assert_file "$rd2/modules/inventory/export/keep.txt" "test module exported a file"
  assert_eq "$(cat "$rd2/modules/inventory/export/keep.txt")" "hello" "exported via icat"
  run "$FA" --purge-run "$rd2"
  [[ "$RC" -eq 0 ]] || fail "--purge-run exited $RC: $OUT"
  assert_no_file "$rd2/modules/inventory/export"
  assert_file "$rd2/findings.jsonl"
  assert_eq "$(jq -r .purge.removed_files "$rd2/run.json")" "1" "purge recorded"
  run "$FA" --verify "$rd2"
  [[ "$RC" -eq 0 ]] || fail "purged run does not verify: $OUT"
fi

# 5. Tampering is detected.
printf 'x' >>"$rd/findings.jsonl"
run "$FA" --verify "$rd"
[[ "$RC" -ne 0 ]] || fail "--verify accepted a changed file"
assert_contains "$OUT" "changed: findings.jsonl" "tamper message"

# 6. exFAT target: the NTFS-only module is skipped with the reason.
ex="$TEST_TMP/exfat.img"
make_exfat_fixture "$ex"
loop_ro "$ex"
exloop="$LOOP"
analyze --target "$exloop" --preset quick --output "$out" --case-id T-EX
[[ "$RC" -eq 0 ]] || fail "exFAT run exited $RC: $OUT"
rd3="$(run_dirs "$out" T-EX | tail -n1)"
assert_eq "$(jq -r '.volumes[0].fs_type' "$rd3/run.json")" "exfat" "exFAT detected"
# 4I.23: a volume with no operating system on it is recorded as storage, with the real ifind.
assert_eq "$(jq -r '.volumes[0].role' "$rd3/run.json")" "storage" "exFAT volume is storage"
inv="$(jq -c '.modules[] | select(.name == "inventory")' "$rd3/run.json")"
assert_contains "$inv" '"status":"skipped"' "NTFS module skipped on exFAT"
assert_contains "$inv" "needs a ntfs volume" "skip reason"

# 6b. Task 4I.18: a memory-only run records the choice, mounts its tmpfs only while a step runs,
# and leaves no copy and no mount behind.
analyze --target "$loop" --preset quick --output "$out" --case-id T-MEM --exhibit-id EX-1 \
  --reference-time 2026-11-15T00:00:00Z --reference-source "test clock" --write-blocker no \
  --memory-only --memory-spill skip
[[ "$RC" -eq 0 ]] || fail "memory-only run exited $RC: $OUT"
rdm="$(run_dirs "$out" T-MEM | tail -n1)"
assert_eq "$(jq -r .config.memory_only "$rdm/run.json")" "true" "memory-only recorded"
assert_eq "$(jq -r .config.memory_spill "$rdm/run.json")" "skip" "spill choice recorded"
assert_eq "$(jq -r '[.module_events.malware[]? | select(.event == "memory_only")] | length' \
  "$rdm/run.json")" "1" "the hash step worked in memory"
if findmnt -rn -o TARGET | grep -qF "$rdm"; then fail "a tmpfs is still mounted in $rdm"; fi
left="$(find "$rdm/modules" -path '*/.pending*' -type f 2>/dev/null | head -n1)"
[[ -z "$left" ]] || fail "a copy was left behind: $left"

# 7. A writable device is refused before anything is read.
loop_rw "$ex"
rw="$LOOP"
analyze --target "$rw" --preset quick --output "$out" --case-id T-RW
[[ "$RC" -eq 1 ]] || fail "writable target not refused (rc $RC)"
assert_contains "$OUT" "not read-only" "refusal message"

pass "quick run, signature, replay, exFAT skip, memory-only, writable refusal"
