#!/usr/bin/env bash
# Open the file behind a finding (task 4H.14), on a real run of an NTFS volume on a read-only
# loop device: the copy is made from the target read-only by inode and checked against the
# run's SHA-256, the opening is recorded in run.json (who, when, finding ID, hash) and the run is
# signed again and still verifies; the viewer's unit has no network, sees only its scratch
# folder writable, cannot read OUTPUT, and gets a private bus. Refused: a picture screening did
# not clear, and a target that is not the run's. The target is unchanged throughout.
# AIRLOCK_OPEN_DRY_VIEW prints the viewer's unit instead of starting it (no desktop here).
# Task 4H.16: a case hash list match is reported during the run and escalation offered after.
set -euo pipefail
# shellcheck source=tests/functional/test_analyze_helpers.sh
source "$(dirname "${BASH_SOURCE[0]}")/test_analyze_helpers.sh"

[[ -x "$FA" ]] || skip "forensic-analyze is not present yet ($FA)"
analyze_require
require_cmd python3 jq mkntfs ntfscp
unset AIRLOCK_EXTRA_MODULES
[[ -n "${SUDO_UID:-}" && "${SUDO_UID}" != 0 ]] || skip "needs sudo from a normal user (the viewer runs as that user)"

img="$TEST_TMP/ntfs.img"
truncate -s 64M "$img"
mkntfs -F -Q -q -L OPENTEST "$img" >/dev/null
printf 'A neutral note for the open test.\n' >"$TEST_TMP/note.txt"
cp "$REPO_ROOT/tests/fixtures/ai/neutral/report-two-pages.pdf" "$TEST_TMP/report.pdf"
cp "$REPO_ROOT/tests/fixtures/ai/neutral/landscape.png" "$TEST_TMP/picture.png"
for f in note.txt report.pdf picture.png; do ntfscp -q "$img" "$TEST_TMP/$f" "$f"; done
before="$(sha256_of "$img")"
loop_ro "$img"
out="$AIRLOCK_OUTPUT_DIR"
# Task 4H.16: note.txt is on a case hash list, so the run says so at once and offers escalation.
sha256_of "$TEST_TMP/note.txt" >"$TEST_TMP/case-list.txt"
run "$BIN_DIR/forensic-import" --case-hashes "$TEST_TMP/case-list.txt" --name "Test list"
assert_eq "$RC" 0 "case list imported: $OUT"
analyze --target "$LOOP" --preset quick --output "$out" --case-id T-OPEN \
  --reference-time 2026-11-15T00:00:00Z --reference-source "test clock" --write-blocker no
[[ "$RC" -eq 0 ]] || fail "the run exited $RC: $OUT"
rd="$(run_dirs "$out" T-OPEN | tail -n1)"
assert_contains "$OUT" "1 file(s) of this run are on a case hash list. To stop and escalate now: sudo forensic-escalate --run $rd" \
  "the match is reported as soon as hash triage ends"
assert_contains "$OUT" "on the case hash list 'Test list'" "the run's end offers escalation"
assert_contains "$OUT" "To escalate now, run: sudo forensic-escalate --run $rd --finding F-" "with no terminal: the command"
assert_contains "$OUT" "never opens, copies, moves or deletes" "and what it will do"
[[ ! -e "$rd/ESCALATED" ]] || fail "an offer with no answer escalated the run"
first_id() {
  python3 -c 'import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
r = c.execute("SELECT finding_ids FROM files WHERE lower(filename) = lower(?)", (sys.argv[2],)).fetchone()
print(r[0].split()[0] if r else "")' "$rd/case.sqlite" "$1"
}
note_id="$(first_id note.txt)"
pdf_id="$(first_id report.pdf)"
pic_id="$(first_id picture.png)"
if ! [[ "$note_id" =~ ^F-[0-9]{6}$ && "$pdf_id" =~ ^F- && "$pic_id" =~ ^F- ]]; then
  listed="$(python3 -c 'import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
print([tuple(r) for r in c.execute("SELECT path, sha256, finding_ids FROM files")])' "$rd/case.sqlite")"
  fail "no findings for the files: '$note_id' '$pdf_id' '$pic_id'; files: $listed; modules: $(jq -c '[.modules[] | [.name, .status, .reason]]' "$rd/run.json"); volumes: $(jq -c '[.volumes[]? | [.index, .fs_type]]' "$rd/run.json")"
fi

user="$(id -nu "$SUDO_UID")"
export AIRLOCK_OPEN_SCRATCH="$TEST_TMP/open" AIRLOCK_OPEN_DRY_VIEW=1 DISPLAY=:99
export AIRLOCK_VIEW_RUNTIME_DIR="$TEST_TMP/rt"
mkdir -p "$AIRLOCK_VIEW_RUNTIME_DIR"
open_it() { run "$FA" --open "$rd" --finding "$1"; }

# A text file: copied, checked, recorded, shown in the sandbox.
open_it "$note_id"
if [[ "$RC" -ne 0 ]]; then
  csvs="$(find "$rd/modules/malware" -maxdepth 3 | head -20 | tr '\n' ' ')"
  head_csv="$(find "$rd/modules/malware" -name 'batch-*.csv' -exec head -n3 {} + 2>/dev/null | tr '\n' '|')"
  fail "open note.txt exited $RC: $OUT; malware folder: $csvs; csv: $head_csv"
fi
assert_contains "$OUT" "the copy matches the run's sha256"
copy="$(find "$AIRLOCK_OPEN_SCRATCH" -name "${note_id}_note.txt")"
[[ -f "$copy" ]] || fail "no copy of note.txt in the scratch folder"
cmp -s "$copy" "$TEST_TMP/note.txt" || fail "the copy differs from the file put on the volume"
assert_eq "$(stat -c '%u %a' "$copy")" "$SUDO_UID 400" "the copy is the analyst's, read-only"
unit="$(grep '^viewer unit: ' <<<"$OUT" | tail -n1)"
for want in PrivateNetwork=yes PrivateDevices=yes ProtectSystem=strict ProtectHome=tmpfs \
  "ReadWritePaths=$(dirname "$copy")" "InaccessiblePaths=-$out" "--uid=$SUDO_UID" \
  /usr/bin/dbus-run-session gnome-text-editor "$copy"; do
  assert_contains "$unit" "$want" "viewer unit has $want"
done
rec="$(jq -c '.followups[-1]' "$rd/run.json")"
assert_eq "$(jq -r '[.kind, .status, .finding_id, .by] | join(" ")' <<<"$rec")" "open ok $note_id $user" "the opening is recorded"
assert_eq "$(jq -r '.copy.sha256' <<<"$rec")" "$(sha256_of "$TEST_TMP/note.txt")" "the recorded hash is the file's"
assert_eq "$(jq -r '.expected.sha256' <<<"$rec")" "$(jq -r '.copy.sha256' <<<"$rec")" "checked against the run"
assert_eq "$(jq -r '.target_check.method' <<<"$rec")" "serial_size_sample" "the target was shown to be the run's"
[[ -f "$rd/outputs.sha256.prev-1" ]] || fail "the earlier signed list was not kept"
run "$FA" --verify "$rd"
assert_eq "$RC" 0 "the run verifies after the opening: $OUT"

# A PDF: rendered to page pictures in the sandbox, then shown in the picture viewer.
open_it "$pdf_id"
[[ "$RC" -eq 0 ]] || fail "open report.pdf exited $RC: $OUT"
units="$(grep '^viewer unit: ' <<<"$OUT")"
assert_eq "$(wc -l <<<"$units")" 3 "a PDF: make the pages folder, render the pages, view them"
assert_contains "$(sed -n 2p <<<"$units")" "pdftoppm" "pages rendered in the sandbox"
assert_contains "$(sed -n 2p <<<"$units")" "PrivateNetwork=yes" "rendering has no network"
assert_contains "$(sed -n 3p <<<"$units")" "eog" "the pages open in the picture viewer"

# A picture the run did not screen: refused before anything is recorded.
n_before="$(jq '.followups | length' "$rd/run.json")"
open_it "$pic_id"
[[ "$RC" -ne 0 ]] || fail "an unscreened picture was opened: $OUT"
assert_contains "$OUT" "screening did not clear"
assert_eq "$(jq '.followups | length' "$rd/run.json")" "$n_before" "a refusal records nothing"

# Another drive of the same size in the loop's place: refused, nothing copied.
other="$TEST_TMP/other.img"
truncate -s 64M "$other"
mkntfs -F -Q -q -L OTHER "$other" >/dev/null
losetup -d "$LOOP"
LOOP2="$(losetup -r --show "$LOOP" "$other")"
_analyze_loops+=("$LOOP2")
open_it "$note_id"
[[ "$RC" -ne 0 ]] || fail "a different target was opened: $OUT"
assert_contains "$OUT" "not the one this run was made from"

assert_eq "$(sha256_of "$img")" "$before" "the target is unchanged"
pass "open: checked copy by inode, recorded and re-signed, sandboxed viewer; refusals hold"
