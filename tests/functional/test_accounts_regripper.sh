#!/usr/bin/env bash
# Tasks 4I.24, 4I.26: RegRipper, the second parser for account names, device history and account
# activity, on synthetic hives (tests/unit/regf_writer.py, account_hives.py, activity_hives.py;
# made-up accounts and devices, no real hive). Its samparse and profilelist output must give the
# names, RIDs, SIDs and profile folders the built-in reader gives, so the cross-check
# (forensic_analyze.accounts.cross_check) says "agree"; its usbstor, mp2, recentdocs, typedpaths,
# userassist and shellbags output must give what forensic_analyze.activity reads. Runs where
# RegRipper is installed (the image); skipped elsewhere, or failed with
# AIRLOCK_REQUIRE_ALL_PARSERS=1.
# shellcheck source=tests/functional/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

require_cmd python3
if ! command -v regripper >/dev/null 2>&1; then
  [[ "${AIRLOCK_REQUIRE_ALL_PARSERS:-0}" == "1" ]] && fail "regripper is not installed"
  skip "needs 'regripper'"
fi

out="$(PYTHONPATH="$PYLIB:$REPO_ROOT/tests/unit" python3 - "$TEST_TMP" <<'PY'
import subprocess, sys
from pathlib import Path
import account_hives as t
from forensic_analyze import accounts
from forensic_analyze.parsers import regf

tmp = Path(sys.argv[1])
(tmp / "SAM").write_bytes(t.sam_hive())
(tmp / "SOFTWARE").write_bytes(t.software_hive())
def rip(hive: str, plugin: str) -> str:
    cp = subprocess.run(["regripper", "-r", str(tmp / hive), "-p", plugin],
                        capture_output=True, text=True, check=False)
    if cp.returncode != 0:
        sys.exit(f"regripper -p {plugin} exited {cp.returncode}: {cp.stderr.strip()[-300:]}")
    return cp.stdout
users = accounts.regripper_users(rip("SAM", "samparse"))
profiles = accounts.regripper_profiles(rip("SOFTWARE", "profilelist"))
found, _ = accounts.windows_accounts(regf.Hive(t.sam_hive()), regf.Hive(t.software_hive()))
xv = accounts.cross_check(found, users, profiles)
print(f"users={sorted(users.items())}")
print(f"tester={xv.get(t.MACHINE + '-1001')} admin={xv.get(t.MACHINE + '-500')}")
PY
)" || fail "RegRipper run: $out"
assert_contains "$out" "users=[(500, 'Administrator'), (1001, 'tester')]" "samparse names and RIDs"
assert_contains "$out" "tester=agree admin=agree" "RegRipper agrees with the built-in reader"

act="$(PYTHONPATH="$PYLIB:$REPO_ROOT/tests/unit" python3 - "$TEST_TMP" <<'PY'
import subprocess, sys
from pathlib import Path
import activity_hives as h
from forensic_analyze import activity as a
from forensic_analyze.parsers import regf

files = h.write_all(Path(sys.argv[1]))
def rip(hive: str, plugin: str) -> str:
    cp = subprocess.run(["regripper", "-r", str(files[hive]), "-p", plugin],
                        capture_output=True, text=True, check=False)
    if cp.returncode != 0:
        sys.exit(f"regripper -p {plugin} exited {cp.returncode}: {cp.stderr.strip()[-300:]}")
    return cp.stdout
system, nt, uc = (regf.Hive(files[n].read_bytes()) for n in ("SYSTEM", "NTUSER.DAT", "UsrClass.dat"))
checks = {
    "usbstor": (a.rr_serials(rip("SYSTEM", "usbstor")), {d.serial for d in a.usb_devices(system)}),
    "mp2": (a.rr_volumes(rip("NTUSER.DAT", "mp2")),
            {e.value.lower() for e in a.mountpoints(nt) if e.value.startswith("{")}),
    "recentdocs": (a.rr_recent(rip("NTUSER.DAT", "recentdocs")), [e.value for e in a.recent_docs(nt)]),
    "typedpaths": (a.rr_typed(rip("NTUSER.DAT", "typedpaths")), [e.value for e in a.typed_paths(nt)]),
    "userassist": (a.rr_userassist(rip("NTUSER.DAT", "userassist")),
                   {e.value: e.details["run_count"] for e in a.user_assist(nt)}),
    "shellbags": (a.rr_shellbags(rip("UsrClass.dat", "shellbags")),
                  {a.bag_path_key(e.value) for e in a.shell_bags(uc)} - {""}),
}
for name, (rr, ours) in checks.items():
    print(f"{name}={'agree' if rr == ours and ours else f'differ rr={rr!r} ours={ours!r}'}")
PY
)" || fail "RegRipper activity run: $act"
for plugin in usbstor mp2 recentdocs typedpaths userassist shellbags; do
  assert_contains "$act" "$plugin=agree" "RegRipper $plugin agrees with the built-in reader"
done
pass "RegRipper reads the synthetic hives as the built-in reader does"
