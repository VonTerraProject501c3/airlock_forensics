#!/usr/bin/env bash
# The review windows on a real (headless) desktop (tasks 4H.13, 4H.14). A headless GNOME Shell
# runs for the sudo user, with a private session bus that can start no service, in a runtime
# folder under /run; nothing appears on any screen and no TCP port is opened.
#   * the "ask the database" window is drawn for a run, then closes;
#   * a probe started exactly as forensic-analyze --open starts a viewer sees only loopback,
#     cannot write outside its scratch folder (its own /tmp and /var/tmp are private and go
#     with the unit), cannot read OUTPUT, and can reach the display;
#   * each kind of file (picture, PDF and Word as rendered pages, audio, text) is prepared and
#     shown in that unit, its viewer running until it is stopped.
set -euo pipefail
# shellcheck source=tests/functional/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_root
require_cmd gnome-shell systemd-run python3 ss runuser /usr/bin/dbus-run-session
[[ -n "${SUDO_UID:-}" && "${SUDO_UID}" != 0 ]] || skip "needs sudo from a normal user (the windows run as that user)"
/usr/bin/python3 -c "import gi; gi.require_version('Gtk', '4.0')" 2>/dev/null || skip "needs python3-gi and GTK 4"
user="$(id -nu "$SUDO_UID")"
gid="$(id -g "$SUDO_UID")"
export AIRLOCK_PYLIB="$PYLIB"

# A runtime folder the sandbox can see (PrivateTmp hides /tmp), owned by the user.
rt="$(mktemp -d /run/airlock-review-test.XXXXXX)"
chmod 0700 "$rt"
chown "$SUDO_UID:$gid" "$rt"
bus_conf="$rt/bus.conf"
python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); from forensic_analyze import opener; open(sys.argv[2], "w").write(opener.BUS_CONFIG)' "$PYLIB" "$bus_conf"
chown "$SUDO_UID:$gid" "$bus_conf"
ports_before="$(ss -ltnH | awk '{print $4}' | sort)"
shell_pid=""
# shellcheck disable=SC2317 # run by on_exit
stop_shell() {
  # The shell runs in a session of its own (setsid): stop exactly that process group.
  if [[ -n "$shell_pid" ]]; then
    kill -TERM -- "-$shell_pid" 2>/dev/null || true
    sleep 2
    kill -KILL -- "-$shell_pid" 2>/dev/null || true
  fi
  findmnt -rn -o TARGET | grep "^$rt" | sort -r | xargs -r -n1 umount -l 2>/dev/null || true
  rm -rf --one-file-system "$rt"
}
on_exit stop_shell
setsid runuser -u "$user" -- env -i PATH=/usr/bin:/bin HOME="$rt" XDG_RUNTIME_DIR="$rt" \
  /usr/bin/dbus-run-session --config-file="$bus_conf" -- gnome-shell --headless --wayland --no-x11 \
  --virtual-monitor 1024x768 --wayland-display=wl-review >"$TEST_TMP/shell.log" 2>&1 &
shell_pid=$!
for _ in $(seq 1 100); do [[ -S "$rt/wl-review" ]] && break; sleep 0.2; done
[[ -S "$rt/wl-review" ]] || { tail -5 "$TEST_TMP/shell.log"; fail "the headless GNOME Shell did not start"; }
desk=(PATH=/usr/bin:/bin HOME="$rt" XDG_RUNTIME_DIR="$rt" WAYLAND_DISPLAY=wl-review GDK_BACKEND=wayland)

# A run with a case database, readable by the user.
run_dir="$TEST_TMP/output/cases/C-1/R-1"
mkdir -p "$run_dir"
python3 - "$PYLIB" "$REPO_ROOT/tests/unit" "$run_dir" <<'PY'
import sys
from pathlib import Path
sys.path[:0] = [sys.argv[1], sys.argv[2]]
from test_findings_support import build_run
from forensic_analyze import export_sqlite
build_run(Path(sys.argv[3]))
export_sqlite.build(Path(sys.argv[3]))
PY
chmod -R a+rX "$TEST_TMP/output"
chmod a+x "$TEST_TMP"

# 1. The "ask the database" window is drawn and closes by itself.
run runuser -u "$user" -- env -i "${desk[@]}" PYTHONPATH="$PYLIB" AIRLOCK_ASKDB_QUIT_AFTER_S=3 \
  AIRLOCK_LLAMA_URL=http://127.0.0.1:9 AIRLOCK_LLAMA_NO_START=1 AIRLOCK_OUTPUT_DIR="$TEST_TMP/output" \
  /usr/bin/python3 -m airlock_ai.askdb_window --show "$run_dir"
assert_eq "$RC" 0 "the window ran: $OUT"
assert_contains "$OUT" "window shown with" "the window was drawn on the headless desktop"
echo "ok: the ask-the-database window is drawn"

# The viewer's unit, exactly as forensic-analyze --open builds it, for PROGRAM...
scratch="$rt/open/F-000001-test"
mkdir -p "$scratch/home"
chown -R "$SUDO_UID:$gid" "$rt/open"
viewer_unit() { # PROGRAM...: prints the systemd-run argv, NUL-separated
  AIRLOCK_OUTPUT_DIR="$TEST_TMP/output" python3 - "$PYLIB" "$scratch" "$SUDO_UID" "$rt" "$TEST_TMP/output" "$@" <<'PY'
import pwd, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from forensic_analyze import opener
scratch, user = Path(sys.argv[2]), pwd.getpwuid(int(sys.argv[3]))
env = {"XDG_RUNTIME_DIR": sys.argv[4], "WAYLAND_DISPLAY": "wl-review", "GDK_BACKEND": "wayland",
       "OUT": sys.argv[5]}
prog = sys.argv[6:]
if prog[0] != "/usr/bin/python3":
    prog = opener.private_bus(prog, scratch)
sys.stdout.write("\0".join(opener.unit_argv(prog, scratch, user, env)))
PY
}

# 2. What the unit allows: loopback only, writes only in scratch, no OUTPUT, the display.
probe='import json, os, socket
r = {"devices": sorted(n for _i, n in socket.if_nameindex())}
for name, path in (("scratch", os.environ["HOME"] + "/w"), ("etc", "/etc/airlock-w"), ("var", "/var/lib/airlock-w")):
    try:
        open(path, "w").write("x"); r[name] = "written"
    except OSError as e:
        r[name] = e.strerror
try:
    os.listdir(os.environ["OUT"]); r["output"] = "readable"
except OSError as e:
    r["output"] = e.strerror
s = socket.socket(socket.AF_UNIX)
try:
    s.connect(os.environ["XDG_RUNTIME_DIR"] + "/wl-review"); r["display"] = "reachable"
except OSError as e:
    r["display"] = e.strerror
print(json.dumps(r))'
mapfile -d '' -t argv < <(viewer_unit /usr/bin/python3 -I -c "$probe")
run "${argv[@]/--service-type=exec/--pipe}"
seen="$(grep '^{' <<<"$OUT" | tail -n1)"
[[ -n "$seen" ]] || fail "the probe did not run in the viewer's unit: $OUT"
assert_eq "$(jq -r '.devices | join(",")' <<<"$seen")" "lo" "only loopback in the viewer's unit"
assert_eq "$(jq -r .scratch <<<"$seen")" "written" "the scratch folder is writable"
assert_eq "$(jq -r .etc <<<"$seen")" "Read-only file system" "/etc is not writable"
assert_eq "$(jq -r .var <<<"$seen")" "Read-only file system" "/var/lib is not writable"
assert_ne "$(jq -r .output <<<"$seen")" "readable" "OUTPUT cannot even be read"
assert_eq "$(jq -r .display <<<"$seen")" "reachable" "the display can be reached"
echo "ok: the viewer's unit is cut off and can draw"

# 3. Each kind of file is prepared (office to PDF, PDF to page pictures) and its viewer runs,
#    all in that unit (viewer exit 124: still running when stopped after 8 s).
fix="$REPO_ROOT/tests/fixtures/ai/neutral"
printf 'neutral text\n' >"$scratch/F-000001_note.txt"
cp "$fix/landscape.png" "$scratch/F-000001_picture.png"
cp "$fix/report-two-pages.pdf" "$scratch/F-000001_report.pdf"
cp "$fix/tone-440hz.wav" "$scratch/F-000001_tone.wav"
if command -v soffice >/dev/null 2>&1; then
  mkdir -p "$TEST_TMP/lo"
  printf 'A neutral letter.\n' >"$TEST_TMP/lo/letter.txt"
  HOME="$TEST_TMP/lo" soffice --headless --convert-to docx --outdir "$TEST_TMP/lo" "$TEST_TMP/lo/letter.txt" >/dev/null 2>&1 || true
  [[ -f "$TEST_TMP/lo/letter.docx" ]] && cp "$TEST_TMP/lo/letter.docx" "$scratch/F-000001_letter.docx"
fi
chown -R "$SUDO_UID:$gid" "$scratch"
py_lists() { # FUNCTION FILE DIR: an opener function's argv(s), one NUL-separated file each in DIR
  rm -rf "$3"
  mkdir -p "$3"
  python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); from pathlib import Path; from forensic_analyze import opener
out = getattr(opener, sys.argv[2])(Path(sys.argv[3]))
for n, a in enumerate(out if not out or isinstance(out[0], list) else [out]):
    Path(sys.argv[4], f"{n:02d}").write_text("\0".join(a))' "$PYLIB" "$1" "$2" "$3"
}
files=(picture.png report.pdf tone.wav note.txt)
[[ -f "$scratch/F-000001_letter.docx" ]] && files+=(letter.docx)
for f in "${files[@]}"; do
  copy="$scratch/F-000001_$f"
  rm -rf "$scratch/pages"
  py_lists prepare_argvs "$copy" "$TEST_TMP/prep"
  for step in "$TEST_TMP"/prep/*; do
    [[ -f "$step" ]] || continue
    mapfile -d '' -t prep <"$step"
    mapfile -d '' -t argv < <(viewer_unit "${prep[@]}")
    run "${argv[@]/--service-type=exec/--pipe}"
    assert_eq "$RC" 0 "${prep[0]} for $f ran in the sandbox: $OUT"
  done
  py_lists viewer_argv "$copy" "$TEST_TMP/view"
  mapfile -d '' -t viewer <"$TEST_TMP/view/00"
  mapfile -d '' -t argv < <(viewer_unit timeout -k 3 8 "${viewer[@]}")
  run "${argv[@]/--service-type=exec/--pipe}"
  assert_eq "$RC" 124 "${viewer[0]} ran in the sandbox for $f until stopped (exit $RC): $OUT"
  case "$f" in *.pdf | *.docx) [[ -n "$(find "$scratch/pages" -name 'page*.png' 2>/dev/null)" ]] || fail "no pages rendered for $f" ;; esac
  echo "ok: $f is prepared and shown by ${viewer[0]} in the viewer's unit"
done

ports_after="$(ss -ltnH | awk '{print $4}' | sort)"
new_ports="$(comm -13 <(printf '%s\n' "$ports_before") <(printf '%s\n' "$ports_after"))"
[[ -z "$new_ports" ]] || fail "a TCP port was opened during the test: $new_ports"
pass "review windows: the window is drawn, the viewers run cut off and can draw, no port opened"
