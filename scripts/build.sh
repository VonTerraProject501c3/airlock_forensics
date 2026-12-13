#!/usr/bin/env bash
# Build the AIRLOCK raw image with Packer (task 1.7).
#
# Reads the ISO pin from ansible/group_vars/all/pins.yml and the drive layout, apt snapshot,
# and version from ansible/group_vars/all/main.yml, so those files stay the single source.
# Uses exactly the pinned Packer and QEMU plugin versions: if they are missing it downloads
# them from releases.hashicorp.com into the cache and checks their SHA-256 against pins.yml.
# A fresh SSH key is made for each build and deleted afterwards; it is never stored.
#
# Build inputs baked into the image (Packer uploads them; the image never uses a network):
#   * the trusted asset manifest, its signature and public key (task 2B.15). A release build
#     takes assets/manifest.json, assets/manifest.json.sig and assets/manifest-signing.pub.pem
#     (written by .github/workflows/release.yml) and stops if any is missing or the signature
#     does not verify. --dev makes a throwaway key and a manifest from this checkout instead
#     and labels the image "dev" in /etc/airlock/build-info.json; never publish a dev image.
#   * goss (pins.goss_linux_amd64), checked by SHA-256, for forensic-provision's self-test
#     (task 2B.6). Required for a release build; a dev build goes on without it when unpinned.
#
# Usage: scripts/build.sh [options]
#   --dev               development build: throwaway manifest signing key (see above)
#   --manifest-dir DIR  folder with manifest.json, manifest.json.sig and
#                       manifest-signing.pub.pem for a release build (default: assets/)
#   --output DIR        output folder (default: output/airlock-<version>)
#   --cache DIR         download cache (default: cache/)
#   --accel MODE        auto (default), kvm, or tcg. auto refuses to build without /dev/kvm.
#   --force             replace an existing output folder
#   --zstd-level N      compression level for the published archive (default 15)
#   --idempotence-check run site.yml twice in the guest and fail on any change
#   --var KEY=VALUE     extra Packer variable (repeatable)
#   --dry-run           check inputs, print the Packer variables and command, build nothing
#   --prepare-tools     only fetch and check the pinned Packer, QEMU plugin and goss, then stop
#   --mirror DIR        build from the project's archive (scripts/archive_assets.py): Packer, its
#                       QEMU plugin, goss and the Ubuntu ISO are taken from DIR/pins/ when their
#                       SHA-256 matches, and DIR is served on 127.0.0.1 so the build VM reads the
#                       pinned downloads and the hashed pip packages from it (http://10.0.2.2,
#                       QEMU's address for this host). Every hash is checked as without it; apt
#                       still reads the dated snapshot.ubuntu.com
#   --pins FILE         pins file (default: ansible/group_vars/all/pins.yml)
#   --vars FILE         main variables file (default: ansible/group_vars/all/main.yml)
#   -h, --help          this help
#
# Exit status: 0 on success; 1 with one line saying what failed and what to do next.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

PACKER_VERSION="1.11.2"
QEMU_PLUGIN_VERSION="1.1.8"
PACKER_PIN="packer_linux_amd64"
QEMU_PLUGIN_PIN="packer_plugin_qemu_linux_amd64"
GOSS_PIN="goss_linux_amd64"

pins_file="$repo_root/ansible/group_vars/all/pins.yml"
vars_file="$repo_root/ansible/group_vars/all/main.yml"
output_dir=""
cache_dir="$repo_root/cache"
accel="auto"
force=0
dry_run=0
prepare_only=0
zstd_level=15
idempotence=0
extra_vars=()
build_kind="release"
manifest_dir="$repo_root/assets"
mirror_dir=""

die() {
  printf 'build.sh: %s\n' "$*" >&2
  exit 1
}
log() { printf 'build.sh: %s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

usage() { sed -n '2,/^# Exit status/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

while (($#)); do
  case "$1" in
    --dev) build_kind="dev"; shift ;;
    --manifest-dir) manifest_dir="${2:?--manifest-dir needs a folder}"; shift 2 ;;
    --output) output_dir="${2:?--output needs a folder}"; shift 2 ;;
    --cache) cache_dir="${2:?--cache needs a folder}"; shift 2 ;;
    --accel) accel="${2:?--accel needs auto, kvm, or tcg}"; shift 2 ;;
    --force) force=1; shift ;;
    --zstd-level) zstd_level="${2:?--zstd-level needs a number}"; shift 2 ;;
    --idempotence-check) idempotence=1; shift ;;
    --var) extra_vars+=("${2:?--var needs KEY=VALUE}"); shift 2 ;;
    --dry-run) dry_run=1; shift ;;
    --prepare-tools) prepare_only=1; shift ;;
    --pins) pins_file="${2:?--pins needs a file}"; shift 2 ;;
    --mirror) mirror_dir="${2:?--mirror needs a folder}"; shift 2 ;;
    --vars) vars_file="${2:?--vars needs a file}"; shift 2 ;;
    -h | --help) usage; exit 0 ;;
    *) die "unknown option '$1'. Run scripts/build.sh --help." ;;
  esac
done

case "$accel" in auto | kvm | tcg) ;; *) die "--accel must be auto, kvm, or tcg, not '$accel'." ;; esac
if ! [[ "$zstd_level" =~ ^[0-9]+$ ]] || ((zstd_level < 1 || zstd_level > 19)); then
  die "--zstd-level must be 1 to 19, not '$zstd_level'."
fi
for kv in "${extra_vars[@]+"${extra_vars[@]}"}"; do
  [[ "$kv" =~ ^[a-z_][a-z0-9_]*=.*$ ]] || die "--var '$kv' is not KEY=VALUE."
done
if [[ -n "$mirror_dir" ]]; then
  [[ -d "$mirror_dir/pins" ]] ||
    die "--mirror $mirror_dir is not an archive (no pins/ folder). Make one with scripts/archive_assets.py sync."
  mirror_dir="$(realpath -- "$mirror_dir")"
fi

# ---------------------------------------------------------------------------- host checks
[[ "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]] ||
  die "the build host must be Linux x86_64 (this is $(uname -s) $(uname -m))."
have python3 || die "python3 is missing. Install it (apt install python3 python3-yaml) and rerun."
python3 -c 'import yaml' 2>/dev/null || die "Python YAML support is missing. Install it (apt install python3-yaml) and rerun."
have openssl || die "openssl is missing. Install it (apt install openssl) and rerun."
[[ -f "$pins_file" ]] || die "pins file $pins_file not found."
[[ -f "$vars_file" ]] || die "variables file $vars_file not found."

if ((prepare_only)); then
  have curl || die "curl is missing. Install it (apt install curl) and rerun."
elif ((!dry_run)); then
  missing=()
  for c in qemu-system-x86_64 qemu-img zstd sha256sum curl; do have "$c" || missing+=("$c"); done
  ((${#missing[@]} == 0)) ||
    die "missing tools: ${missing[*]}. Install them (apt install qemu-system-x86 qemu-utils zstd coreutils curl) and rerun."
fi

if ((prepare_only)); then
  : # no VM is started
elif [[ "$accel" == "auto" ]]; then
  if [[ -r /dev/kvm && -w /dev/kvm ]]; then
    accel=kvm
  elif ((dry_run)); then
    accel=tcg
    log "no usable /dev/kvm; a real build would need --accel tcg (dry run continues)"
  else
    die "no usable /dev/kvm. Enable virtualisation (KVM) on this host, or rerun with --accel tcg to emulate (many hours)."
  fi
elif [[ "$accel" == "kvm" ]] && ! [[ -r /dev/kvm && -w /dev/kvm ]] && ((!dry_run)); then
  die "--accel kvm was asked for but /dev/kvm is not usable. Add your user to the kvm group, or use --accel tcg."
fi

# ---------------------------------------------------------------------------- inputs
# One KEY=VALUE per line from the pins and variables files. Values are checked here.
read_inputs() {
  python3 - "$pins_file" "$vars_file" "$PACKER_PIN" "$QEMU_PLUGIN_PIN" "$GOSS_PIN" <<'PY'
import re
import sys

import yaml

pins_path, vars_path, packer_pin, plugin_pin, goss_pin = sys.argv[1:6]
with open(pins_path, encoding="utf-8") as fh:
    pins = (yaml.safe_load(fh) or {}).get("pins") or {}
with open(vars_path, encoding="utf-8") as fh:
    main = yaml.safe_load(fh) or {}


def fail(msg: str) -> None:
    print(f"ERROR={msg}")
    sys.exit(0)


iso = pins.get("ubuntu_server_iso")
if not iso:
    fail("pins.ubuntu_server_iso is missing from the pins file")
sha = iso.get("sha256")
if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
    fail("pins.ubuntu_server_iso.sha256 is not pinned (null or not 64 hex characters); fill it first")
url = iso.get("url") or ""
if not url.startswith("https://"):
    fail("pins.ubuntu_server_iso.url must be an https URL")

out = {"ISO_URL": url, "ISO_SHA256": sha}
for key, pin in (("PACKER", packer_pin), ("QEMU_PLUGIN", plugin_pin), ("GOSS", goss_pin)):
    entry = pins.get(pin) or {}
    out[f"{key}_URL"] = entry.get("url") or ""
    out[f"{key}_SHA256"] = entry.get("sha256") or ""
    out[f"{key}_PIN_VERSION"] = str(entry.get("version") or "")

snap = str(main.get("apt_snapshot", ""))
if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", snap):
    fail("apt_snapshot in main.yml must look like 20261101T000000Z")
out["APT_SNAPSHOT"] = snap
out["USE_APT_SNAPSHOT"] = "true" if main.get("use_apt_snapshot", True) else "false"
for key in ("esp_size_mib", "assets_partition_gib", "output_partition_gib", "root_image_gib"):
    val = main.get(key)
    if not isinstance(val, int) or isinstance(val, bool) or val <= 0:
        fail(f"{key} in main.yml must be a positive whole number")
    out[key.upper()] = str(val)
ver = str(main.get("airlock_version", ""))
if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]*", ver):
    fail("airlock_version in main.yml must be letters, digits, dots, plus or minus")
out["AIRLOCK_VERSION"] = ver
out["AIRLOCK_USER"] = str(main.get("airlock_user", "analyst"))
for k, v in out.items():
    if "\n" in v:
        fail(f"{k} contains a line break")
    print(f"{k}={v}")
PY
}

declare -A in=()
while IFS='=' read -r key value; do
  [[ -n "$key" ]] || continue
  in["$key"]="$value"
done < <(read_inputs)
[[ -z "${in[ERROR]:-}" ]] || die "${in[ERROR]}."
[[ -n "${in[ISO_SHA256]:-}" ]] || die "could not read $pins_file and $vars_file."

[[ "${in[PACKER_PIN_VERSION]}" == "$PACKER_VERSION" ]] ||
  die "pins.$PACKER_PIN.version is '${in[PACKER_PIN_VERSION]}' but build.sh pins Packer $PACKER_VERSION. Make them match."
[[ "${in[QEMU_PLUGIN_PIN_VERSION]}" == "$QEMU_PLUGIN_VERSION" ]] ||
  die "pins.$QEMU_PLUGIN_PIN.version is '${in[QEMU_PLUGIN_PIN_VERSION]}' but build.sh pins the QEMU plugin $QEMU_PLUGIN_VERSION. Make them match."

version="${in[AIRLOCK_VERSION]}"
[[ -n "$output_dir" ]] || output_dir="$repo_root/output/airlock-$version"
output_dir="$(realpath -m -- "$output_dir")"
cache_dir="$(realpath -m -- "$cache_dir")"
if ((prepare_only)); then
  mkdir -p -- "$cache_dir" || die "could not create $cache_dir."
elif ((!dry_run)); then
  mkdir -p -- "$(dirname -- "$output_dir")" "$cache_dir" ||
    die "could not create $(dirname -- "$output_dir") or $cache_dir."
fi

if [[ -e "$output_dir" ]] && ((!force)) && ((!dry_run)) && ((!prepare_only)); then
  die "output folder $output_dir already exists. Move it away or rerun with --force."
fi

# Build metadata: SOURCE_DATE_EPOCH makes the date reproducible.
if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then
  [[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]+$ ]] || die "SOURCE_DATE_EPOCH must be whole seconds."
  build_date="$(date -u -d "@$SOURCE_DATE_EPOCH" +%Y-%m-%dT%H:%M:%SZ)"
else
  build_date="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
fi
git_commit="unknown"
if have git && git -C "$repo_root" rev-parse --git-dir >/dev/null 2>&1; then
  git_commit="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || echo unknown)"
  if [[ -n "$(git -C "$repo_root" status --porcelain 2>/dev/null)" ]]; then
    git_commit="$git_commit-dirty"
  fi
fi

# ---------------------------------------------------------------------------- pinned tools
tools_dir="$cache_dir/tools"
plugin_dir="$cache_dir/packer-plugins"

# mirror_file PIN URL: the archived copy of a pinned file (DIR/pins/<pin>/<file>), if any.
mirror_file() {
  local name="${2%%\?*}"
  name="${name##*/}"
  [[ -n "$mirror_dir" && -n "$1" && -n "$name" && -f "$mirror_dir/pins/$1/$name" ]] || return 1
  printf '%s\n' "$mirror_dir/pins/$1/$name"
}

# fetch_pinned URL SHA256 DEST [PIN]: download once, keep by hash, refuse a mismatch. With
# --mirror, the archived copy of PIN is used when its SHA-256 matches.
fetch_pinned() {
  local url="$1" sha="$2" dest="$3" pin="${4:-}" archived
  [[ "$sha" =~ ^[0-9a-f]{64}$ ]] || die "no SHA-256 pinned for $url. Fill it in pins.yml first."
  if [[ -f "$dest" ]] && [[ "$(sha256sum -- "$dest" | cut -d' ' -f1)" == "$sha" ]]; then
    return 0
  fi
  mkdir -p -- "$(dirname -- "$dest")"
  if archived="$(mirror_file "$pin" "$url")"; then
    if [[ "$(sha256sum -- "$archived" | cut -d' ' -f1)" == "$sha" ]]; then
      log "using the archived copy $archived"
      cp -- "$archived" "$dest.part" && mv -f -- "$dest.part" "$dest" && return 0
      die "could not copy $archived to $dest."
    fi
    log "warning: the archived copy $archived does not match its pin; downloading instead"
  fi
  log "downloading $url"
  curl -fsSL --retry 3 -o "$dest.part" -- "$url" || die "download failed: $url. Check the network and rerun."
  [[ "$(sha256sum -- "$dest.part" | cut -d' ' -f1)" == "$sha" ]] ||
    die "SHA-256 mismatch for $url. The file was not used; check pins.yml and the download source."
  mv -f -- "$dest.part" "$dest"
}

unzip_member() { # ZIP MEMBER-REGEX DEST
  python3 - "$1" "$2" "$3" <<'PY'
import re
import shutil
import sys
import zipfile

zpath, pattern, dest = sys.argv[1:4]
with zipfile.ZipFile(zpath) as zf:
    names = [n for n in zf.namelist() if re.fullmatch(pattern, n)]
    if len(names) != 1:
        sys.exit(f"expected one member matching {pattern} in {zpath}, found {names}")
    with zf.open(names[0]) as src, open(dest, "wb") as dst:
        shutil.copyfileobj(src, dst)
print(names[0])
PY
}

ensure_packer() {
  if have packer && [[ "$(packer version 2>/dev/null | head -n1)" == "Packer v$PACKER_VERSION" ]]; then
    packer_bin="$(command -v packer)"
    return 0
  fi
  local zip="$cache_dir/sha256/${in[PACKER_SHA256]}.zip"
  fetch_pinned "${in[PACKER_URL]}" "${in[PACKER_SHA256]}" "$zip" "$PACKER_PIN"
  mkdir -p -- "$tools_dir/packer-$PACKER_VERSION"
  unzip_member "$zip" 'packer' "$tools_dir/packer-$PACKER_VERSION/packer" >/dev/null ||
    die "could not unpack Packer from $zip. Delete the cache folder and rerun."
  chmod 0755 -- "$tools_dir/packer-$PACKER_VERSION/packer"
  packer_bin="$tools_dir/packer-$PACKER_VERSION/packer"
}

ensure_qemu_plugin() {
  export PACKER_PLUGIN_PATH="$plugin_dir"
  if "$packer_bin" plugins installed 2>/dev/null | grep -q "packer-plugin-qemu_v${QEMU_PLUGIN_VERSION}_"; then
    return 0
  fi
  local zip="$cache_dir/sha256/${in[QEMU_PLUGIN_SHA256]}.zip" member bin
  fetch_pinned "${in[QEMU_PLUGIN_URL]}" "${in[QEMU_PLUGIN_SHA256]}" "$zip" "$QEMU_PLUGIN_PIN"
  mkdir -p -- "$tools_dir/qemu-plugin-$QEMU_PLUGIN_VERSION"
  member="$(unzip_member "$zip" "packer-plugin-qemu_v${QEMU_PLUGIN_VERSION}_x[0-9.]+_linux_amd64" \
    "$tools_dir/qemu-plugin-$QEMU_PLUGIN_VERSION/plugin")" ||
    die "could not unpack the QEMU plugin from $zip. Delete the cache folder and rerun."
  bin="$tools_dir/qemu-plugin-$QEMU_PLUGIN_VERSION/$member"
  mv -f -- "$tools_dir/qemu-plugin-$QEMU_PLUGIN_VERSION/plugin" "$bin"
  chmod 0755 -- "$bin"
  "$packer_bin" plugins install --path "$bin" github.com/hashicorp/qemu >/dev/null ||
    die "packer could not install the QEMU plugin from $bin."
}

# goss for the image (pins.goss_linux_amd64): downloaded on this host only, kept by hash.
goss_cached="$cache_dir/sha256/${in[GOSS_SHA256]:-unpinned}.goss"
goss_pinned() { [[ "${in[GOSS_SHA256]:-}" =~ ^[0-9a-f]{64}$ ]]; }
ensure_goss() {
  goss_pinned || return 1
  fetch_pinned "${in[GOSS_URL]}" "${in[GOSS_SHA256]}" "$goss_cached" "$GOSS_PIN"
}

if ((prepare_only)); then
  ensure_packer
  ensure_qemu_plugin
  if ensure_goss; then
    log "ok: goss ${in[GOSS_PIN_VERSION]} in $goss_cached"
  else
    log "goss is not pinned yet (pins.$GOSS_PIN.sha256 is null); a release build stops until it is"
  fi
  log "ok: $packer_bin ($("$packer_bin" version | head -n1)), plugins in $PACKER_PLUGIN_PATH"
  "$packer_bin" plugins installed
  exit 0
fi

# ---------------------------------------------------------------------------- per-build key
work="$(mktemp -d "${TMPDIR:-/tmp}/airlock-build.XXXXXX")"
mirror_pid=""
cleanup() {
  [[ -z "$mirror_pid" ]] || kill "$mirror_pid" 2>/dev/null || true
  rm -rf -- "$work"
}
trap cleanup EXIT

# The files the guest receives, copied now: Packer uploads them only when provisioning starts,
# tens of minutes in, and the image must hold the tree whose commit it records.
snapshot="$work/repo"
for rel in ansible docs tests/goss packer/scripts; do
  mkdir -p "$snapshot/$(dirname "$rel")"
  cp -a "$repo_root/$rel" "$snapshot/$rel"
done
if [[ "$git_commit" != unknown ]]; then
  now="$(git -C "$repo_root" rev-parse HEAD 2>/dev/null || echo unknown)"
  [[ -n "$(git -C "$repo_root" status --porcelain 2>/dev/null)" ]] && now="$now-dirty"
  [[ "$now" == "$git_commit" ]] || die "the repository changed while the build started ($git_commit, now $now). Rerun."
fi

# Ed25519 via openssl (always present); Packer reads the PKCS#8 key, the guest gets the
# OpenSSH public form.
openssl genpkey -algorithm ed25519 -out "$work/build_key" 2>/dev/null ||
  die "openssl could not make a build key."
chmod 0600 -- "$work/build_key"
pubkey="$(openssl pkey -in "$work/build_key" -pubout -outform DER | python3 -c '
import base64, struct, sys
raw = sys.stdin.buffer.read()[-32:]
def s(b): return struct.pack(">I", len(b)) + b
print("ssh-ed25519 " + base64.b64encode(s(b"ssh-ed25519") + s(raw)).decode() + " airlock-build-ephemeral")
')" || die "could not derive the build public key."

# ---------------------------------------------------------------------------- image inputs
# Staged in $work/inputs and uploaded by Packer to /var/tmp/airlock-inputs; the base role
# (image_inputs.yml) checks them again and installs them. Decision log 2026-11-15.
inputs="$work/inputs"
mkdir -p -- "$inputs"
manifest_files=(manifest.json manifest.json.sig manifest-signing.pub.pem)
verify_manifest() { # DIR
  openssl pkeyutl -verify -pubin -inkey "$1/manifest-signing.pub.pem" -rawin \
    -in "$1/manifest.json" -sigfile "$1/manifest.json.sig" >/dev/null 2>&1
}

if [[ "$build_kind" == "release" ]]; then
  manifest_dir="$(realpath -m -- "$manifest_dir")"
  for f in "${manifest_files[@]}"; do
    [[ -s "$manifest_dir/$f" ]] ||
      die "release build: $manifest_dir/$f is missing. The release workflow writes the signed manifest there before building; for a test build rerun with --dev."
  done
  verify_manifest "$manifest_dir" ||
    die "release build: $manifest_dir/manifest.json.sig does not verify with $manifest_dir/manifest-signing.pub.pem. Re-sign the manifest (scripts/sign-manifest.sh) and rerun."
  for f in "${manifest_files[@]}"; do cp -- "$manifest_dir/$f" "$inputs/$f"; done
  log "release build: trusted manifest from $manifest_dir (signature verified)"
else
  # A throwaway key that exists only for this build: the image trusts this dev manifest and
  # nothing signed with the release key. The private key is deleted right after signing.
  "$repo_root/scripts/gen-signing-key.sh" --out-dir "$work/devkey" >/dev/null ||
    die "--dev: could not make a throwaway signing key (scripts/gen-signing-key.sh)."
  python3 "$repo_root/scripts/gen-manifest.py" --pins "$pins_file" --main "$vars_file" \
    --release "$version-dev" --out "$inputs/manifest.json" >/dev/null 2>&1 ||
    die "--dev: scripts/gen-manifest.py could not write a manifest. Run it alone to see why."
  "$repo_root/scripts/sign-manifest.sh" --key "$work/devkey/manifest-signing.key.pem" \
    --pub "$work/devkey/manifest-signing.pub.pem" --manifest "$inputs/manifest.json" >/dev/null ||
    die "--dev: scripts/sign-manifest.sh could not sign the dev manifest."
  cp -- "$work/devkey/manifest-signing.pub.pem" "$inputs/manifest-signing.pub.pem"
  rm -rf -- "$work/devkey"
  verify_manifest "$inputs" || die "--dev: the dev manifest does not verify; nothing was built."
  log "DEV build: throwaway manifest signing key; this image is labelled dev and must not be published"
fi

goss_note="none"
if goss_pinned; then
  if ((dry_run)); then
    if [[ -f "$goss_cached" ]]; then
      cp -- "$goss_cached" "$inputs/goss"
      goss_note="${in[GOSS_SHA256]} (cached)"
    else
      goss_note="${in[GOSS_SHA256]} (a real build downloads it)"
    fi
  else
    ensure_goss
    cp -- "$goss_cached" "$inputs/goss"
    goss_note="${in[GOSS_SHA256]}"
  fi
elif [[ "$build_kind" == "release" ]] && ((!dry_run)); then
  die "release build: pins.$GOSS_PIN.sha256 is not pinned, so goss cannot be baked in for the provisioning self-test. Fill it and rerun."
else
  log "goss is not pinned (pins.$GOSS_PIN.sha256 is null): this image gets no goss and forensic-provision's self-test will not run"
  goss_note="not pinned"
fi
if [[ -f "$inputs/goss" ]]; then
  chmod 0755 -- "$inputs/goss"
  [[ "$(sha256sum -- "$inputs/goss" | cut -d' ' -f1)" == "${in[GOSS_SHA256]}" ]] ||
    die "the staged goss does not match pins.$GOSS_PIN.sha256. Delete $goss_cached and rerun."
fi

AL_KIND="$build_kind" python3 - "$inputs" <<'PY'
import hashlib
import json
import os
import sys
from pathlib import Path

inputs = Path(sys.argv[1])
manifest = inputs / "manifest.json"
goss = inputs / "goss"
data = {
    "schema": 1,
    "kind": os.environ["AL_KIND"],
    "manifest_release": json.loads(manifest.read_text(encoding="utf-8")).get("release", ""),
    "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
    "goss_sha256": hashlib.sha256(goss.read_bytes()).hexdigest() if goss.is_file() else None,
}
(inputs / "build-kind.json").write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
PY
[[ -f "$inputs/build-kind.json" ]] || die "could not write build-kind.json."

boot_wait="10s"
# The ISO's grub menu waits 30 s; under emulation OVMF needs about 15 to 30 s to reach it.
[[ "$accel" == "tcg" ]] && boot_wait="45s"

# ---------------------------------------------------------------------------- archive (--mirror)
iso_url="${in[ISO_URL]}"
mirror_url=""
if [[ -n "$mirror_dir" ]]; then
  if archived_iso="$(mirror_file ubuntu_server_iso "$iso_url")"; then
    iso_url="$archived_iso" # Packer still checks it against the pinned SHA-256
    log "using the archived ISO $archived_iso"
  fi
  if ((dry_run)); then
    mirror_url="http://10.0.2.2:PORT"
  else
    # Served on loopback only; the build VM reaches this host's loopback at 10.0.2.2 (QEMU
    # user networking). Every file it reads is checked against its pinned SHA-256.
    port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
    python3 -m http.server --bind 127.0.0.1 --directory "$mirror_dir" "$port" >"$work/mirror.log" 2>&1 &
    mirror_pid=$!
    for _ in $(seq 1 50); do
      curl -fsS -o /dev/null "http://127.0.0.1:$port/pins/" 2>/dev/null && break
      sleep 0.1
    done
    curl -fsS -o /dev/null "http://127.0.0.1:$port/pins/" ||
      die "could not serve the archive $mirror_dir on 127.0.0.1:$port (see $work/mirror.log)."
    mirror_url="http://10.0.2.2:$port"
    log "serving the archive $mirror_dir to the build VM at $mirror_url"
  fi
fi

# ---------------------------------------------------------------------------- variables
var_file="$work/airlock.pkrvars.json"
# Values travel as environment variables, never pasted into program text.
AL_ACCEL="$accel" AL_USER="${in[AIRLOCK_USER]}" AL_VERSION="$version" \
  AL_SNAPSHOT="${in[APT_SNAPSHOT]}" AL_USE_SNAPSHOT="${in[USE_APT_SNAPSHOT]}" \
  AL_ASSETS="${in[ASSETS_PARTITION_GIB]}" AL_OUTPUT="${in[OUTPUT_PARTITION_GIB]}" \
  AL_ROOT="${in[ROOT_IMAGE_GIB]}" AL_ESP="${in[ESP_SIZE_MIB]}" AL_BOOT_WAIT="$boot_wait" \
  AL_DATE="$build_date" AL_KEY="$work/build_key" AL_PUBKEY="$pubkey" AL_COMMIT="$git_commit" \
  AL_IDEMPOTENCE="$idempotence" AL_ISO_SHA="${in[ISO_SHA256]}" AL_ISO_URL="$iso_url" \
  AL_OUT="$output_dir" AL_ZSTD="$zstd_level" AL_INPUTS="$inputs" AL_MIRROR_URL="$mirror_url" \
  AL_SRC="$snapshot" \
  python3 - "$var_file" "${extra_vars[@]+"${extra_vars[@]}"}" <<'PY'
import json
import os
import sys

e = os.environ
out = {
    "accelerator": e["AL_ACCEL"],
    "airlock_user": e["AL_USER"],
    "airlock_version": e["AL_VERSION"],
    "apt_snapshot": e["AL_SNAPSHOT"],
    "assets_partition_gib": int(e["AL_ASSETS"]),
    "boot_wait": e["AL_BOOT_WAIT"],
    "build_date": e["AL_DATE"],
    "build_ssh_private_key_file": e["AL_KEY"],
    "build_ssh_public_key": e["AL_PUBKEY"],
    "esp_size_mib": int(e["AL_ESP"]),
    "git_commit": e["AL_COMMIT"],
    "idempotence_check": e["AL_IDEMPOTENCE"] == "1",
    "image_inputs_dir": e["AL_INPUTS"],
    "iso_sha256": e["AL_ISO_SHA"],
    "iso_url": e["AL_ISO_URL"],
    "mirror_url": e["AL_MIRROR_URL"],
    "output_dir": e["AL_OUT"],
    "output_partition_gib": int(e["AL_OUTPUT"]),
    "repo_snapshot_dir": e["AL_SRC"],
    "root_image_gib": int(e["AL_ROOT"]),
    "use_apt_snapshot": e["AL_USE_SNAPSHOT"] == "true",
    "zstd_level": int(e["AL_ZSTD"]),
}
for kv in sys.argv[2:]:
    key, _, value = kv.partition("=")
    out[key] = value
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(out, fh, indent=2, sort_keys=True)
    fh.write("\n")
PY

packer_args=(build -var-file="$var_file")
((force)) && packer_args+=(-force)
packer_args+=("$repo_root/packer")

if ((dry_run)); then
  log "dry run: no image is built"
  printf 'packer_version=%s\nqemu_plugin_version=%s\naccelerator=%s\noutput=%s\n' \
    "$PACKER_VERSION" "$QEMU_PLUGIN_VERSION" "$accel" "$output_dir"
  printf 'build_kind=%s\ngoss=%s\n' "$build_kind" "$goss_note"
  printf 'image inputs: %s\n' "$(cd "$inputs" && find . -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort | paste -sd' ' -)"
  printf 'command: packer'
  printf ' %q' "${packer_args[@]}"
  printf '\n'
  # The key path is per run and the public key is not useful to show.
  python3 -c '
import json, sys
data = json.load(open(sys.argv[1], encoding="utf-8"))
data["build_ssh_private_key_file"] = "<temporary>"
data["build_ssh_public_key"] = "<temporary>"
data["image_inputs_dir"] = "<temporary>"
data["repo_snapshot_dir"] = "<temporary>"
print(json.dumps(data, indent=2, sort_keys=True))
' "$var_file"
  exit 0
fi

ensure_packer
ensure_qemu_plugin
export CHECKPOINT_DISABLE=1
export PACKER_CACHE_DIR="$cache_dir/packer"
mkdir -p -- "$PACKER_CACHE_DIR"
export PACKER_LOG=1
export PACKER_LOG_PATH="$output_dir.packer.log"

# --force replaces the output folder. 'packer validate' has no -force and refuses a folder that
# exists (one left by an aborted build), so remove it here; a dry run has already exited.
if ((force)) && [[ -e "$output_dir" ]]; then
  log "--force: removing the existing output folder $output_dir"
  rm -rf -- "$output_dir"
fi

log "validating the Packer template"
if ! validate_out="$("$packer_bin" validate -var-file="$var_file" "$repo_root/packer" 2>&1)"; then
  printf '%s\n' "$validate_out" >&2
  die "packer validate failed (its message is above). Fix the cause and rerun."
fi

log "building AIRLOCK $version ($accel). Packer log: $PACKER_LOG_PATH"
[[ "$accel" == "tcg" ]] && log "emulation is slow: expect several hours"
"$packer_bin" "${packer_args[@]}" ||
  die "packer build failed. Read the end of $PACKER_LOG_PATH and $output_dir/serial.log, fix the cause, and rerun with --force."

log "done: $output_dir"
(cd "$output_dir" && cat SHA256SUMS)
