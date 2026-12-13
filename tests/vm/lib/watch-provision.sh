#!/usr/bin/env bash
# Watch one provisioning boot through the QEMU guest agent (tasks 2B.8, 2B.16), next to QEMU.
# forensic-provision reboots when it finishes, and QEMU runs with -no-reboot, so success ends
# the boot. A failure did not: the guest sat at the desktop until the job's timeout (3 hours,
# found on 2026-11-19). This asks the guest every WATCH_INTERVAL seconds how
# airlock-provision.service is doing; when it failed, or finished without rebooting, it saves
# the unit's journal to LOG and powers the guest off.
#
# Usage: tests/vm/lib/watch-provision.sh QGA_SOCKET LOG
# Exit: 0 the guest went away (provisioning rebooted) or finished without a reboot;
#       1 provisioning failed (journal in LOG); 2 bad usage.
# AIRLOCK_QGA replaces "python3 tests/vm/lib/qga.py" (tests). Lives in lib/ because every
# tests/vm/*.sh runs inside the guest.
# Test: tests/functional/test_build_qemu_harness.sh
set -euo pipefail
(($# == 2)) || {
  echo "usage: watch-provision.sh QGA_SOCKET LOG" >&2
  exit 2
}
sock="$1" log="$2"
lib="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
interval="${WATCH_INTERVAL:-30}"
grace="${WATCH_GRACE:-4}" # polls a finished unit gets to reboot before the guest is stopped
read -r -a qga_cmd <<<"${AIRLOCK_QGA:-python3 $lib/qga.py}"
qga() { "${qga_cmd[@]}" --socket "$sock" "$@"; }
unit=airlock-provision.service

save_journal() {
  qga exec --timeout 60 -- journalctl -b -u "$unit" --no-pager -n 120 >"$log" 2>&1 || true
}

# The agent starts early in boot; give the firmware and the kernel time.
qga wait --timeout "${WATCH_BOOT_TIMEOUT:-900}" >/dev/null 2>&1 || exit 0
finished=0
while sleep "$interval"; do
  [[ -S "$sock" ]] || exit 0 # QEMU exited: provisioning rebooted (or the job stopped it)
  if ! out="$(qga exec --timeout 30 -- systemctl show -p ActiveState -p Result \
    -p ExecMainStartTimestampMonotonic "$unit" 2>/dev/null)"; then
    continue # agent busy or going down; the socket check above decides
  fi
  state="$(sed -n 's/^ActiveState=//p' <<<"$out")"
  started="$(sed -n 's/^ExecMainStartTimestampMonotonic=//p' <<<"$out")"
  case "$state" in
    failed)
      save_journal
      echo "watch-provision: $unit failed; journal saved to $log" >&2
      qga shutdown >/dev/null 2>&1 || true
      exit 1
      ;;
    inactive)
      [[ "${started:-0}" != 0 ]] || continue # not started yet
      finished=$((finished + 1))
      if ((finished >= grace)); then
        save_journal
        echo "watch-provision: $unit finished without rebooting; stopping the guest" >&2
        qga shutdown >/dev/null 2>&1 || true
        exit 0
      fi
      ;;
    *) finished=0 ;;
  esac
done
