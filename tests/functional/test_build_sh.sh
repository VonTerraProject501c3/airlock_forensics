#!/usr/bin/env bash
# scripts/build.sh (task 1.7): reads the pins and variables, refuses unpinned or malformed
# inputs, passes the right Packer variables, and fetches the pinned Packer and QEMU plugin
# only when their SHA-256 matches pins.yml. No VM is started (dry run and --prepare-tools).
# shellcheck source=tests/functional/lib.sh
. "$(dirname "$0")/lib.sh"
require_cmd python3 openssl sha256sum
python3 -c 'import yaml' 2>/dev/null || skip "needs python3-yaml"

build="$REPO_ROOT/scripts/build.sh"
pins="$REPO_ROOT/ansible/group_vars/all/pins.yml"
main="$REPO_ROOT/ansible/group_vars/all/main.yml"
pin() { python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["pins"][sys.argv[2]][sys.argv[3]])' "$pins" "$1" "$2"; }
var() { python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))[sys.argv[2]])' "$main" "$1"; }
json_of() { printf '%s\n' "$1" | sed -n '/^{/,/^}/p'; }
jget() { python3 -c 'import json,sys; print(json.loads(sys.stdin.read())[sys.argv[1]])' "$1"; }

# ---------------------------------------------------------------- dry run (dev build)
# An empty cache: the first dry run must not depend on what --prepare-tools left in cache/.
SOURCE_DATE_EPOCH=1700000000 run "$build" --dev --dry-run --output "$TEST_TMP/out" --var boot_wait=5s \
  --cache "$TEST_TMP/empty-cache"
assert_eq "$RC" 0 "dry run: $OUT"
assert_contains "$OUT" "build_kind=dev"
assert_contains "$OUT" "DEV build: throwaway manifest signing key"
assert_contains "$OUT" "image inputs: build-kind.json manifest-signing.pub.pem manifest.json manifest.json.sig"
vars="$(json_of "$OUT")"
assert_eq "$(jget iso_sha256 <<<"$vars")" "$(pin ubuntu_server_iso sha256)" "ISO hash from pins.yml"
assert_eq "$(jget iso_url <<<"$vars")" "$(pin ubuntu_server_iso url)" "ISO URL from pins.yml"
assert_eq "$(jget apt_snapshot <<<"$vars")" "$(var apt_snapshot)" "apt snapshot from main.yml"
assert_eq "$(jget assets_partition_gib <<<"$vars")" "$(var assets_partition_gib)" "ASSETS size"
assert_eq "$(jget output_partition_gib <<<"$vars")" "$(var output_partition_gib)" "OUTPUT size"
assert_eq "$(jget root_image_gib <<<"$vars")" "$(var root_image_gib)" "root size"
assert_eq "$(jget esp_size_mib <<<"$vars")" "$(var esp_size_mib)" "ESP size"
assert_eq "$(jget airlock_version <<<"$vars")" "$(var airlock_version)" "version"
assert_eq "$(jget build_date <<<"$vars")" "2023-11-14T22:13:20Z" "SOURCE_DATE_EPOCH honoured"
assert_eq "$(jget output_dir <<<"$vars")" "$TEST_TMP/out" "output folder"
assert_eq "$(jget boot_wait <<<"$vars")" "5s" "--var override"
assert_eq "$(jget build_ssh_private_key_file <<<"$vars")" "<temporary>" "key path not shown"
assert_eq "$(jget image_inputs_dir <<<"$vars")" "<temporary>" "inputs folder is per build"
assert_contains "$OUT" "packer_version=1.11.2"
assert_contains "$OUT" "qemu_plugin_version=1.1.8"
assert_contains "$OUT" "command: packer build -var-file="
assert_not_contains "$OUT" "PRIVATE KEY"
assert_eq "$(jget mirror_url <<<"$vars")" "" "no archive: every file comes from its own URL"

# --mirror DIR (decision log 2026-11-20): the archived ISO is used and the VM gets the archive URL.
iso_name="$(pin ubuntu_server_iso url)"
iso_name="${iso_name##*/}"
mkdir -p "$TEST_TMP/archive/pins/ubuntu_server_iso"
: >"$TEST_TMP/archive/pins/ubuntu_server_iso/$iso_name"
run "$build" --dev --dry-run --output "$TEST_TMP/out" --mirror "$TEST_TMP/archive"
assert_eq "$RC" 0 "dry run with --mirror: $OUT"
vars="$(sed -n '/^{/,/^}/p' <<<"$OUT")"
assert_eq "$(jget iso_url <<<"$vars")" "$TEST_TMP/archive/pins/ubuntu_server_iso/$iso_name" "archived ISO used"
assert_eq "$(jget iso_sha256 <<<"$vars")" "$(pin ubuntu_server_iso sha256)" "and still checked against its pin"
assert_eq "$(jget mirror_url <<<"$vars")" "http://10.0.2.2:PORT" "the VM reads the archive at the QEMU host address"
run "$build" --dev --dry-run --mirror "$TEST_TMP/out"
assert_eq "$RC" 1 "a folder without pins/ is refused"
assert_contains "$OUT" "is not an archive (no pins/ folder)"

# ---------------------------------------------------------------- release build: signed manifest required
# No manifest in the folder: refused, with the way out named.
mkdir -p "$TEST_TMP/no-manifest"
run "$build" --dry-run --manifest-dir "$TEST_TMP/no-manifest"
assert_eq "$RC" 1 "release build without a manifest refused"
assert_contains "$OUT" "release build: $TEST_TMP/no-manifest/manifest.json is missing"
assert_contains "$OUT" "--dev"

# A signed manifest (made here with a throwaway key, as the release workflow does with its own).
rel="$TEST_TMP/release-assets"
"$REPO_ROOT/scripts/gen-signing-key.sh" --out-dir "$TEST_TMP/relkey" >/dev/null
python3 "$REPO_ROOT/scripts/gen-manifest.py" --release v9.9.9 --out "$rel/manifest.json" >/dev/null 2>&1
"$REPO_ROOT/scripts/sign-manifest.sh" --key "$TEST_TMP/relkey/manifest-signing.key.pem" \
  --manifest "$rel/manifest.json" >/dev/null
cp "$TEST_TMP/relkey/manifest-signing.pub.pem" "$rel/"
run "$build" --dry-run --manifest-dir "$rel"
assert_eq "$RC" 0 "release dry run: $OUT"
assert_contains "$OUT" "build_kind=release"
assert_contains "$OUT" "signature verified"
assert_not_contains "$OUT" "DEV build"

# A manifest changed after signing: refused.
cp -r "$rel" "$TEST_TMP/tampered"
printf ' ' >>"$TEST_TMP/tampered/manifest.json"
run "$build" --dry-run --manifest-dir "$TEST_TMP/tampered"
assert_eq "$RC" 1 "edited manifest refused"
assert_contains "$OUT" "does not verify"

# ---------------------------------------------------------------- refusals
bad_pins="$TEST_TMP/pins-null.yml"
python3 - "$pins" "$bad_pins" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
d["pins"]["ubuntu_server_iso"]["sha256"] = None
yaml.safe_dump(d, open(sys.argv[2], "w"))
PY
run "$build" --dry-run --pins "$bad_pins"
assert_eq "$RC" 1 "null ISO hash refused"
assert_contains "$OUT" "not pinned"

bad_main="$TEST_TMP/main-bad.yml"
python3 - "$main" "$bad_main" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
d["apt_snapshot"] = "latest"
yaml.safe_dump(d, open(sys.argv[2], "w"))
PY
run "$build" --dry-run --vars "$bad_main"
assert_eq "$RC" 1 "bad snapshot refused"
assert_contains "$OUT" "apt_snapshot"

bad_ver="$TEST_TMP/pins-ver.yml"
python3 - "$pins" "$bad_ver" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
d["pins"]["packer_linux_amd64"]["version"] = "1.0.0"
yaml.safe_dump(d, open(sys.argv[2], "w"))
PY
run "$build" --dry-run --pins "$bad_ver"
assert_eq "$RC" 1 "Packer version mismatch refused"
assert_contains "$OUT" "Make them match"

run "$build" --dry-run --zstd-level 40
assert_eq "$RC" 1 "bad zstd level"
run "$build" --bogus
assert_eq "$RC" 1 "unknown option"
assert_contains "$OUT" "unknown option"
run "$build" --dry-run --var 'Bad Key=1'
assert_eq "$RC" 1 "bad --var"

# ---------------------------------------------------------------- pinned tool download
# Fake release zips: a 'packer' that records plugin installs, and a plugin binary.
dl="$TEST_TMP/dl"
mkdir -p "$dl"
log="$TEST_TMP/packer-calls"
python3 - "$dl" "$log" <<'PY'
import sys, zipfile, os
dl, log = sys.argv[1:3]
fake_packer = f"""#!/usr/bin/env bash
case "$1" in
  version) echo "Packer v1.11.2" ;;
  plugins) echo "$*" >>'{log}'; [[ "$2" == installed ]] && cat '{log}.installed' 2>/dev/null; [[ "$2" == install ]] && echo "$4" >'{log}.installed' ;;
esac
exit 0
"""
with zipfile.ZipFile(os.path.join(dl, "packer.zip"), "w") as z:
    z.writestr("packer", fake_packer)
with zipfile.ZipFile(os.path.join(dl, "plugin.zip"), "w") as z:
    z.writestr("LICENSE.txt", "MPL-2.0")
    z.writestr("packer-plugin-qemu_v1.1.8_x5.0_linux_amd64", "#!/bin/sh\nexit 0\n")
with open(os.path.join(dl, "goss-linux-amd64"), "w") as f:
    f.write("#!/bin/sh\necho fake goss\n")
PY
fake_pins="$TEST_TMP/pins-fake.yml"
python3 - "$pins" "$fake_pins" "$(sha256_of "$dl/packer.zip")" "$(sha256_of "$dl/plugin.zip")" \
  "$(sha256_of "$dl/goss-linux-amd64")" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
d["pins"]["packer_linux_amd64"]["url"] = "https://releases.example.invalid/packer.zip"
d["pins"]["packer_linux_amd64"]["sha256"] = sys.argv[3]
d["pins"]["packer_plugin_qemu_linux_amd64"]["url"] = "https://releases.example.invalid/plugin.zip"
d["pins"]["packer_plugin_qemu_linux_amd64"]["sha256"] = sys.argv[4]
d["pins"]["goss_linux_amd64"]["url"] = "https://releases.example.invalid/goss-linux-amd64"
d["pins"]["goss_linux_amd64"]["sha256"] = sys.argv[5]
yaml.safe_dump(d, open(sys.argv[2], "w"))
PY
stub packer 'echo "Packer v0.0.1"' # wrong version on PATH: build.sh must fetch the pinned one
stub curl "
out=''; url=''
while ((\$#)); do case \"\$1\" in -o) out=\"\$2\"; shift 2 ;; --) url=\"\$2\"; shift 2 ;; *) shift ;; esac; done
cp '$dl'/\"\$(basename \"\$url\")\" \"\$out\""

run "$build" --prepare-tools --pins "$fake_pins" --cache "$TEST_TMP/cache"
assert_eq "$RC" 0 "prepare tools: $OUT"
assert_file "$TEST_TMP/cache/tools/packer-1.11.2/packer"
assert_file "$TEST_TMP/cache/tools/qemu-plugin-1.1.8/packer-plugin-qemu_v1.1.8_x5.0_linux_amd64"
assert_contains "$(cat "$log")" "plugins install --path $TEST_TMP/cache/tools/qemu-plugin-1.1.8/packer-plugin-qemu_v1.1.8_x5.0_linux_amd64 github.com/hashicorp/qemu"
goss_sha="$(sha256_of "$dl/goss-linux-amd64")"
assert_file "$TEST_TMP/cache/sha256/$goss_sha.goss" "pinned goss fetched into the cache"

# The cached goss is staged for the image, checked against its pin (2B.6).
run "$build" --dev --dry-run --pins "$fake_pins" --cache "$TEST_TMP/cache"
assert_eq "$RC" 0 "dev dry run with goss: $OUT"
assert_contains "$OUT" "goss=$goss_sha (cached)"
assert_contains "$OUT" "image inputs: build-kind.json goss manifest-signing.pub.pem"
run "$build" --dry-run --pins "$fake_pins" --cache "$TEST_TMP/cache" --manifest-dir "$rel"
assert_eq "$RC" 0 "release dry run with goss: $OUT"
assert_contains "$OUT" "goss=$goss_sha (cached)"
# A cached file that no longer matches the pin is refused.
printf 'changed' >>"$TEST_TMP/cache/sha256/$goss_sha.goss"
run "$build" --dev --dry-run --pins "$fake_pins" --cache "$TEST_TMP/cache"
assert_eq "$RC" 1 "changed cached goss refused"
assert_contains "$OUT" "does not match pins.goss_linux_amd64.sha256"
cp "$dl/goss-linux-amd64" "$TEST_TMP/cache/sha256/$goss_sha.goss"

# Second run: cached zip and installed plugin are reused, nothing is downloaded again.
stub curl 'echo "unexpected download" >&2; exit 9'
: >"$log"
run "$build" --prepare-tools --pins "$fake_pins" --cache "$TEST_TMP/cache"
assert_eq "$RC" 0 "prepare tools from cache: $OUT"
assert_not_contains "$(cat "$log")" "plugins install --path"

# --mirror: with downloads failing, the archived copies (DIR/pins/<pin>/<file>) are used; an
# archived copy that does not match its pin is never used (decision log 2026-11-20).
arc="$TEST_TMP/arc"
mkdir -p "$arc/pins/packer_linux_amd64" "$arc/pins/packer_plugin_qemu_linux_amd64" "$arc/pins/goss_linux_amd64"
cp "$dl/packer.zip" "$arc/pins/packer_linux_amd64/"
cp "$dl/plugin.zip" "$arc/pins/packer_plugin_qemu_linux_amd64/"
cp "$dl/goss-linux-amd64" "$arc/pins/goss_linux_amd64/"
: >"$log"
run "$build" --prepare-tools --pins "$fake_pins" --cache "$TEST_TMP/cache-arc" --mirror "$arc"
assert_eq "$RC" 0 "prepare tools from the archive with no network: $OUT"
assert_contains "$OUT" "using the archived copy $arc/pins/packer_linux_amd64/packer.zip"
assert_file "$TEST_TMP/cache-arc/sha256/$goss_sha.goss" "goss from the archive"
printf 'bit rot' >>"$arc/pins/packer_linux_amd64/packer.zip"
run "$build" --prepare-tools --pins "$fake_pins" --cache "$TEST_TMP/cache-arc2" --mirror "$arc"
assert_eq "$RC" 1 "a bad archived copy is not used (and the download fails here)"
assert_contains "$OUT" "does not match its pin; downloading instead"
assert_file "$arc/pins/packer_linux_amd64/packer.zip" "the archived copy is left alone"

# A download whose hash differs from the pin is refused and not kept.
python3 - "$fake_pins" <<'PY'
import sys, yaml
d = yaml.safe_load(open(sys.argv[1]))
d["pins"]["packer_linux_amd64"]["sha256"] = "0" * 64
yaml.safe_dump(d, open(sys.argv[1], "w"))
PY
stub curl "
out=''; url=''
while ((\$#)); do case \"\$1\" in -o) out=\"\$2\"; shift 2 ;; --) url=\"\$2\"; shift 2 ;; *) shift ;; esac; done
cp '$dl'/\"\$(basename \"\$url\")\" \"\$out\""
run "$build" --prepare-tools --pins "$fake_pins" --cache "$TEST_TMP/cache2"
assert_eq "$RC" 1 "hash mismatch refused"
assert_contains "$OUT" "SHA-256 mismatch"
[[ -z "$(find "$TEST_TMP/cache2" -type f -name '*.zip' 2>/dev/null)" ]] || fail "mismatched download was kept"

pass "build.sh"
