#!/usr/bin/env bash
# goss localhost-resolves (task 1.5) must pass on a system with no network address, as AIRLOCK
# always is: run its command in an empty network namespace with the image's /etc/hosts. A lookup
# that asks only for configured address families (getent ahostsv4: AI_ADDRCONFIG) finds nothing
# there even though /etc/hosts names localhost; it failed provisioning on the 1 TB test drive
# (2026-11-25).
set -euo pipefail
# shellcheck source=tests/functional/lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
require_root
require_cmd unshare getent python3
python3 -c 'import yaml' 2>/dev/null || skip "needs python3-yaml"

check="$(python3 -c 'import sys, yaml
c = yaml.safe_load(open(sys.argv[1]))["command"]["localhost-resolves"]
print(c["exec"])
for p in c["stdout"]: print(p)' "$REPO_ROOT/tests/goss/base.yaml")"
cmd="$(head -n1 <<<"$check")"
pattern="$(sed -n '2p' <<<"$check")"
pattern="${pattern#/}"
pattern="${pattern%/}"

# The image's hosts file (ansible/roles/base/tasks/hostname.yml), naming this host.
hosts="$TEST_TMP/hosts"
printf '127.0.0.1 localhost\n127.0.1.1 %s\n::1 localhost ip6-localhost ip6-loopback\n' \
  "$(hostname)" >"$hosts"
# shellcheck disable=SC2016 # expanded by the inner shell
run unshare --net --mount sh -c 'mount --bind "$1" /etc/hosts && exec sh -c "$2"' sh "$hosts" "$cmd"
assert_eq "$RC" 0 "localhost-resolves with no network: $OUT"
grep -Eq -- "$pattern" <<<"$OUT" || fail "output does not match $pattern: $OUT"
pass "localhost and the host name resolve with no network"
