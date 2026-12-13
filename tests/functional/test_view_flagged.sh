#!/usr/bin/env bash
# Viewing a flagged file on purpose (task 4H.15), on real runs of an NTFS volume on a read-only
# loop device, screened with the stub backend (it flags one neutral test shape as sexual; no
# sensitive media is used). Without --view-flagged the file is refused; with it, a run whose
# recorded authority is "other" is refused; a law-enforcement run needs the finding ID typed
# back, and then the view is recorded in run.json (flagged, authority kind, who, when, hash).
# The authority kind is self-declared at the start and recorded in run.json and the session
# log. The target is unchanged throughout.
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
mkntfs -F -Q -q -L FLAGTEST "$img" >/dev/null
fix="$REPO_ROOT/tests/fixtures/ai/neutral"
ntfscp -q "$img" "$fix/shapes-squares.png" squares.png # the stub flags this one as sexual
ntfscp -q "$img" "$fix/landscape.png" landscape.png
before="$(sha256_of "$img")"
loop_ro "$img"
out="$AIRLOCK_OUTPUT_DIR"
export AIRLOCK_SCREEN_BACKEND="stub:$REPO_ROOT/tests/fixtures/ai/stub-scores.json"
modules="inventory,malware,images"
common=(--target "$LOOP" --preset custom --modules "$modules" --output "$out"
  --reference-time 2026-11-15T00:00:00Z --reference-source "test clock" --write-blocker no)
first_id() {
  python3 -c 'import sqlite3, sys
c = sqlite3.connect(f"file:{sys.argv[1]}?mode=ro", uri=True)
r = c.execute("SELECT finding_ids, sensitive_flag FROM files WHERE lower(filename) = lower(?)", (sys.argv[2],)).fetchone()
print((r[0].split()[0] + " " + str(r[1])) if r else "")' "$1/case.sqlite" "$2"
}

analyze "${common[@]}" --case-id T-OTHER
[[ "$RC" -eq 0 ]] || fail "the run exited $RC: $OUT"
rd_other="$(run_dirs "$out" T-OTHER | tail -n1)"
assert_eq "$(jq -r .authority_ack.kind "$rd_other/run.json")" "other" "--yes with no kind records other"
read -r sq_id sq_flag <<<"$(first_id "$rd_other" squares.png)"
[[ "$sq_id" =~ ^F- ]] || fail "no finding for squares.png"
assert_eq "$sq_flag" "1" "the stub flagged squares.png"

export AIRLOCK_OPEN_SCRATCH="$TEST_TMP/open" AIRLOCK_OPEN_DRY_VIEW=1 DISPLAY=:99
export AIRLOCK_VIEW_RUNTIME_DIR="$TEST_TMP/rt"
mkdir -p "$AIRLOCK_VIEW_RUNTIME_DIR"
n_followups() { jq '.followups | length' "$1/run.json"; }

run "$FA" --open "$rd_other" --finding "$sq_id"
[[ "$RC" -ne 0 ]] || fail "a flagged file opened without --view-flagged: $OUT"
assert_contains "$OUT" "--view-flagged"
run "$FA" --open "$rd_other" --finding "$sq_id" --view-flagged --confirm-view "$sq_id"
[[ "$RC" -ne 0 ]] || fail "a flagged file opened in a run that is not law enforcement: $OUT"
assert_contains "$OUT" "law-enforcement sessions only"
assert_eq "$(n_followups "$rd_other")" 0 "refusals record nothing"

analyze "${common[@]}" --case-id T-LE --authority-kind law-enforcement
[[ "$RC" -eq 0 ]] || fail "the law-enforcement run exited $RC: $OUT"
rd_le="$(run_dirs "$out" T-LE | tail -n1)"
assert_eq "$(jq -r .authority_ack.kind "$rd_le/run.json")" "law_enforcement" "the kind is recorded in run.json"
read -r le_id _ <<<"$(first_id "$rd_le" squares.png)"

run "$FA" --open "$rd_le" --finding "$le_id" --view-flagged
[[ "$RC" -ne 0 ]] || fail "a flagged file opened with no confirmation and no terminal: $OUT"
assert_contains "$OUT" "--confirm-view"
run "$FA" --open "$rd_le" --finding "$le_id" --view-flagged --confirm-view F-999999
[[ "$RC" -ne 0 ]] || fail "a wrong confirmation opened a flagged file: $OUT"
assert_contains "$OUT" "was not typed back"
assert_eq "$(n_followups "$rd_le")" 0 "a declined view records nothing"

run "$FA" --open "$rd_le" --finding "$le_id" --view-flagged --confirm-view "$le_id"
[[ "$RC" -eq 0 ]] || fail "the confirmed view failed: $OUT"
assert_contains "$OUT" "flagged by screening" "the warning was shown"
assert_contains "$OUT" "To escalate now, run: sudo forensic-escalate --run $rd_le --finding $le_id" \
  "after the view, escalation is offered (task 4H.16)"
[[ ! -e "$rd_le/ESCALATED" ]] || fail "the offer escalated without an answer"
rec="$(jq -c '.followups[-1]' "$rd_le/run.json")"
assert_eq "$(jq -r '[.kind, .status, .flagged, .authority_kind, .finding_id, .by] | join(" ")' <<<"$rec")" \
  "open ok true law_enforcement $le_id $(id -nu "$SUDO_UID")" "the view is recorded"
assert_eq "$(jq -r .copy.sha256 <<<"$rec")" "$(sha256_of "$fix/shapes-squares.png")" "the recorded hash is the file's"
assert_contains "$(grep '^viewer unit: ' <<<"$OUT" | tail -n1)" "PrivateNetwork=yes" "viewed in the same cut-off unit"
run "$FA" --verify "$rd_le"
assert_eq "$RC" 0 "the run verifies after the view: $OUT"

assert_eq "$(sha256_of "$img")" "$before" "the target is unchanged"
pass "flagged files: refused by default and outside law enforcement; confirmed views recorded"
