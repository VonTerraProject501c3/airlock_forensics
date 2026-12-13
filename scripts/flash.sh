#!/usr/bin/env bash
# Write an AIRLOCK image to a removable drive, then prove it was written (tasks 2.1 to 2.5).
#
# Usage:
#   scripts/flash.sh --list [--json]
#   scripts/flash.sh --image FILE --target /dev/sdX [--confirm sdX] [--yes] [options]
#
#   --list              list removable drives (the only drives this script will write)
#   --json              with --list: print the list as JSON (used by make-usb.sh)
#   --image FILE        airlock-<version>.raw or airlock-<version>.raw.zst
#   --sums FILE         SHA256SUMS to check the image against (default: next to the image)
#   --target DEV        the whole drive to erase, for example /dev/sdb (not a partition)
#   --confirm NAME      the drive's kernel name typed back (for example sdb); needed with --yes
#                       or when there is no terminal to type it in
#   --yes               ask nothing; refuses unless --confirm matches the target
#   --headroom-gb N     the drive must be at least image size + N GB (default 8)
#   --expect-serial S   refuse unless the drive reports this serial number
#   --allow-fixed-usb   also accept a disk on the USB bus that the kernel does not mark
#                       removable or hotplug (some USB hard disks, and USB passed through to a
#                       virtual machine). Only with --expect-serial, so it names that one disk.
#   --archive-gib N     after the write is verified, make partition 6 ARCHIVE (exFAT, label
#                       AIRLOCK-ARC) in the last N GiB of the drive, for the project's archive of
#                       pinned downloads (scripts/archive_assets.py). The system grows its root
#                       only up to it and never mounts it. Needs a block or loop device. The
#                       backup GPT is moved to the drive's end first (first boot would do the
#                       same), so the drive no longer reads back as the bare image afterwards.
#   --assets-gib N      give partition 3 ASSETS N GiB on this drive instead of the image's size
#                       (task 4H.11): OUTPUT and the root partition are written N minus the
#                       image's ASSETS size further on, the read-back covers both pieces, then
#                       the partition table is rewritten (same partition GUIDs, names, types)
#                       and ASSETS is made again, empty, as exFAT with the image's label and
#                       volume serial, so the image's fstab still finds it. ASSETS is empty in
#                       every image (staging happens on the drive). N at or below the image's
#                       size changes nothing. Needs a block or loop device.
#   --keep-archive      reflash a drive that already has partition 6 ARCHIVE (made by
#                       --archive-gib) and keep it: the image must end before ARCHIVE starts, and
#                       after the write is verified ARCHIVE is put back at the same sectors
#                       without formatting, then checked (exFAT, label AIRLOCK-ARC).
#   -h, --help          this help
#
# Refuses (exit 3, nothing written): a drive that is not removable, the drive holding '/',
# a drive with any mounted filesystem or in use by LVM, RAID or encryption, a drive smaller
# than the image plus headroom, an image whose SHA-256 does not match SHA256SUMS, and a wrong
# or missing typed confirmation.
# Writes with dd (bs=4M conv=fsync status=progress oflag=direct; a .zst image is
# decompressed into dd), then reads back exactly the written range and compares its SHA-256
# with the uncompressed image's (with --assets-gib, the two written pieces joined).
#
# AIRLOCK_FLASH_TEST=1 (tests only) also accepts a regular file or a loop device as the
# target. Every other check still applies; the tests feed lsblk, findmnt and blockdev stubs.
#
# Exit status: 0 written and verified; 1 failed while writing or verifying; 2 bad usage;
# 3 refused, nothing written.
# Test: tests/functional/test_flash.sh
set -euo pipefail

prog="flash.sh"
test_mode=0
[[ "${AIRLOCK_FLASH_TEST:-0}" == "1" ]] && test_mode=1

usage() { sed -n '2,/^set -euo pipefail$/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'; }
die() {
  printf '%s: %s\n' "$prog" "$*" >&2
  exit 1
}
refuse() {
  printf '%s: refused: %s\n' "$prog" "$*" >&2
  exit 3
}
bad_usage() {
  printf '%s: %s Run scripts/flash.sh --help.\n' "$prog" "$*" >&2
  exit 2
}
log() { printf '%s: %s\n' "$prog" "$*" >&2; }
have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------- JSON helper
# lsblk output is parsed by Python (always on Ubuntu). Model and serial strings come from the
# device itself, so every field is reduced to printable characters without tabs.
read -r -d '' PY_LSBLK <<'PY' || true
import json
import sys

mode = sys.argv[1]


def clean(value):
    # Empty fields become "-": bash's read merges consecutive tabs.
    if value is None:
        return "-"
    text = "".join(ch if ch.isprintable() and ch != "\t" else "?" for ch in str(value))
    return text.strip()[:80] or "-"


def flag(value):
    if isinstance(value, bool):
        return "1" if value else "0"
    return "1" if str(value).strip().lower() in ("1", "true") else "0"


def walk(nodes):
    for node in nodes or []:
        yield node
        yield from walk(node.get("children"))


if mode == "tojson":
    rows = []
    for line in sys.stdin.read().splitlines():
        name, path, rm, hotplug, tran, size, model, serial, problem = line.split("\t")
        def text(v):
            return "" if v == "-" else v

        rows.append({"hotplug": hotplug == "1", "model": text(model), "name": name, "path": path,
                     "problem": text(problem), "rm": rm == "1", "serial": text(serial),
                     "size": int(size), "tran": text(tran)})
    print(json.dumps(rows, indent=2, sort_keys=True))
    sys.exit(0)

data = json.load(sys.stdin)
devices = data.get("blockdevices") or []
if mode == "disks":
    for d in devices:
        size = d.get("size") or 0
        try:
            size = int(size)
        except ValueError:
            size = 0
        print("\t".join([clean(d.get("name")), clean(d.get("type")), flag(d.get("rm")),
                         flag(d.get("hotplug")), clean(d.get("tran")), str(size),
                         clean(d.get("model")), clean(d.get("serial"))]))
elif mode == "tree":
    for node in walk(devices):
        points = node.get("mountpoints")
        if points is None:
            points = [node.get("mountpoint")]
        for point in points:
            if point:
                print("mount\t" + clean(node.get("name")) + "\t" + clean(point))
        kind = clean(node.get("type"))
        if kind not in ("disk", "part", "loop"):
            print("holder\t" + clean(node.get("name")) + "\t" + kind)
elif mode == "rootdisks":
    for node in walk(devices):
        if node.get("type") in ("disk", "loop"):
            print(clean(node.get("name")))
else:
    sys.exit(f"unknown mode {mode}")
PY

py_lsblk() { python3 -c "$PY_LSBLK" "$@"; }

# ---------------------------------------------------------------------------- helpers
human() { awk -v b="$1" 'BEGIN { printf "%.1f GB", b / 1000000000 }'; }

valid_name() { [[ "$1" =~ ^[A-Za-z0-9._-]+$ ]]; }

# disk_rows: one TSV row per whole disk: name type rm hotplug tran size model serial
disk_rows() {
  local json
  json="$(lsblk -J -b -d -o NAME,MODEL,SIZE,RM,HOTPLUG,TRAN,SERIAL,TYPE 2>/dev/null)" ||
    die "lsblk could not list the drives. Install util-linux and rerun."
  printf '%s' "$json" | py_lsblk disks || die "could not read the lsblk output."
}

# removable RM HOTPLUG TRAN: a drive counts as removable when the kernel says so (RM=1), or
# when it is a hot-plugged USB drive: USB SSDs report RM=0 (decision log 2026-11-15).
removable() { [[ "$1" == "1" || ("$2" == "1" && "$3" == "usb") ]]; }

# root_disks: kernel names of the disks that hold '/'. Fails if they cannot be worked out.
root_disks() {
  local src majmin name json=""
  src="$(findmnt -n -o SOURCE --target / 2>/dev/null | head -n1 || true)"
  src="${src%%\[*}"
  if [[ "$src" == /dev/* ]]; then
    json="$(lsblk -J -s -o NAME,TYPE -- "$src" 2>/dev/null || true)"
  fi
  if [[ -z "$json" ]]; then
    majmin="$(findmnt -n -o MAJ:MIN --target / 2>/dev/null | head -n1 | tr -d '[:space:]' || true)"
    if [[ "$majmin" =~ ^[0-9]+:[0-9]+$ && -e "/sys/dev/block/$majmin" ]]; then
      name="$(basename -- "$(readlink -f -- "/sys/dev/block/$majmin")")"
      json="$(lsblk -J -s -o NAME,TYPE -- "/dev/$name" 2>/dev/null || true)"
    fi
  fi
  [[ -n "$json" ]] || return 1
  printf '%s' "$json" | py_lsblk rootdisks
}

# usage_problems NAME: prints one line per mounted filesystem or holder on the disk or its
# partitions. Empty output means not in use.
usage_problems() {
  local name="$1" json kind dev what src
  json="$(lsblk -J -o NAME,TYPE,MOUNTPOINTS -- "/dev/$name" 2>/dev/null ||
    lsblk -J -o NAME,TYPE,MOUNTPOINT -- "/dev/$name" 2>/dev/null || true)"
  if [[ -n "$json" ]]; then
    while IFS=$'\t' read -r kind dev what; do
      case "$kind" in
        mount) printf '%s is mounted at %s\n' "$dev" "$what" ;;
        holder) printf '%s is in use (%s)\n' "$dev" "$what" ;;
      esac
    done < <(printf '%s' "$json" | py_lsblk tree)
  fi
  # Second source: the kernel's mount table. Partitions of a name ending in a digit
  # (nvme0n1, loop0, mmcblk0) carry a 'p' before the number.
  local part_re='[0-9]+'
  [[ "$name" =~ [0-9]$ ]] && part_re='p[0-9]+'
  while IFS= read -r src; do
    src="${src%%\[*}"
    if [[ "$src" =~ ^/dev/${name}(${part_re})?$ ]]; then
      printf '%s is mounted\n' "${src#/dev/}"
    fi
  done < <(findmnt -rn -o SOURCE 2>/dev/null || true)
}

# list_rows: TSV rows for --list: name path rm hotplug tran size model serial problem
list_rows() {
  local roots name kind rm hotplug tran size model serial problem
  roots="$(root_disks || true)"
  while IFS=$'\t' read -r name kind rm hotplug tran size model serial; do
    [[ -n "$name" ]] || continue
    valid_name "$name" || continue
    if [[ "$kind" != "disk" ]] && ! { ((test_mode)) && [[ "$kind" == "loop" ]]; }; then
      continue
    fi
    removable "$rm" "$hotplug" "$tran" || continue
    problem="-"
    if [[ -z "$roots" ]]; then
      problem="cannot tell which drive holds the running system"
    elif grep -qxF -- "$name" <<<"$roots"; then
      problem="holds the running system"
    elif [[ -n "$(usage_problems "$name")" ]]; then
      problem="in use: unmount it first"
    fi
    printf '%s\t/dev/%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$name" "$name" "$rm" "$hotplug" "$tran" \
      "$size" "$model" "$serial" "$problem"
  done < <(disk_rows)
}

do_list() {
  local rows
  rows="$(list_rows)"
  if ((json_out)); then
    printf '%s' "$rows" | py_lsblk tojson
    return 0
  fi
  if [[ -z "$rows" ]]; then
    echo "No removable drives found. Plug in the USB drive and run this again."
    return 0
  fi
  printf '%-10s %-10s %-6s %-28s %-20s %s\n' DEVICE SIZE BUS MODEL SERIAL NOTE
  local name path rm hotplug tran size model serial problem
  while IFS=$'\t' read -r name path rm hotplug tran size model serial problem; do
    [[ "$problem" == "-" ]] && problem="ok"
    printf '%-10s %-10s %-6s %-28s %-20s %s\n' "$path" "$(human "$size")" "$tran" "$model" "$serial" "$problem"
  done <<<"$rows"
}

# ---------------------------------------------------------------------------- arguments
list=0
json_out=0
image=""
sums=""
target=""
confirm=""
yes=0
headroom_gb=8
archive_gib=0
keep_archive=0
assets_gib=0
allow_fixed_usb=0
expect_serial=""
expect_serial_set=0

while (($#)); do
  case "$1" in
    --list) list=1; shift ;;
    --json) json_out=1; shift ;;
    --image) image="${2:-}"; shift 2 || bad_usage "--image needs a file." ;;
    --sums) sums="${2:-}"; shift 2 || bad_usage "--sums needs a file." ;;
    --target) target="${2:-}"; shift 2 || bad_usage "--target needs a device." ;;
    --confirm) confirm="${2:-}"; shift 2 || bad_usage "--confirm needs the device name." ;;
    --yes) yes=1; shift ;;
    --headroom-gb) headroom_gb="${2:-}"; shift 2 || bad_usage "--headroom-gb needs a number." ;;
    --archive-gib) archive_gib="${2:-}"; shift 2 || bad_usage "--archive-gib needs a number." ;;
    --keep-archive) keep_archive=1; shift ;;
    --assets-gib) assets_gib="${2:-}"; shift 2 || bad_usage "--assets-gib needs a number." ;;
    --allow-fixed-usb) allow_fixed_usb=1; shift ;;
    --expect-serial)
      expect_serial="${2:-}"
      expect_serial_set=1
      shift 2 || bad_usage "--expect-serial needs a serial number."
      ;;
    -h | --help) usage; exit 0 ;;
    *) bad_usage "unknown option '$1'." ;;
  esac
done

have python3 || die "python3 is missing. Install it (apt install python3) and rerun."
for c in lsblk findmnt; do
  have "$c" || die "$c is missing. Install util-linux and rerun."
done
((test_mode)) && log "test mode (AIRLOCK_FLASH_TEST=1): regular files and loop devices are accepted as targets"

if ((list)); then
  do_list
  exit 0
fi

[[ -n "$image" ]] || bad_usage "--image is required."
[[ -n "$target" ]] || bad_usage "--target is required."
[[ "$headroom_gb" =~ ^[0-9]+$ ]] || bad_usage "--headroom-gb must be a whole number of GB."
[[ "$archive_gib" =~ ^[0-9]+$ ]] || bad_usage "--archive-gib must be a whole number of GiB."
if ! [[ "$assets_gib" =~ ^[0-9]+$ ]] || ((assets_gib > 16384)); then
  bad_usage "--assets-gib must be a whole number of GiB (at most 16384)."
fi
if ((allow_fixed_usb && !expect_serial_set)); then
  bad_usage "--allow-fixed-usb needs --expect-serial, so it can only name one disk."
fi
for c in dd sha256sum blockdev; do
  have "$c" || die "$c is missing. Install coreutils and util-linux and rerun."
done
if ((archive_gib > 0 && keep_archive)); then
  bad_usage "--archive-gib makes a new ARCHIVE and --keep-archive keeps the one there; pick one."
fi
if ((archive_gib > 0)); then
  for c in sgdisk partx mkfs.exfat; do
    have "$c" || die "$c is missing (needed for --archive-gib). Install gdisk, util-linux and exfatprogs and rerun."
  done
fi
if ((keep_archive)); then
  for c in sgdisk partx blkid; do
    have "$c" || die "$c is missing (needed for --keep-archive). Install gdisk and util-linux and rerun."
  done
fi
if ((assets_gib > 0)); then
  for c in sgdisk partx blkid mkfs.exfat tune.exfat; do
    have "$c" || die "$c is missing (needed for --assets-gib). Install gdisk, util-linux and exfatprogs and rerun."
  done
fi

# ---------------------------------------------------------------------------- image
[[ -f "$image" ]] || refuse "image $image not found. Check the path, or build it with scripts/build.sh."
image="$(cd -- "$(dirname -- "$image")" && pwd)/$(basename -- "$image")"
image_name="$(basename -- "$image")"
[[ -n "$sums" ]] || sums="$(dirname -- "$image")/SHA256SUMS"
[[ -f "$sums" ]] ||
  refuse "no SHA256SUMS found at $sums. Download SHA256SUMS from the same release into the image's folder, or pass --sums FILE."

is_zstd=0
if [[ "$(head -c4 -- "$image" | od -An -tx1 | tr -d ' \n')" == "28b52ffd" ]]; then
  is_zstd=1
  have zstd || die "zstd is missing. Install it (apt install zstd) and rerun."
elif [[ "$image_name" == *.zst ]]; then
  refuse "$image_name ends in .zst but is not a zstd file. Download it again."
fi

# sums_lookup NAME: the SHA-256 listed for NAME in the sums file, lower case.
sums_lookup() {
  local want="$1" hash name
  while read -r hash name; do
    name="${name#\*}"
    name="${name#./}"
    if [[ "$name" == "$want" ]]; then
      hash="${hash,,}"
      [[ "$hash" =~ ^[0-9a-f]{64}$ ]] && printf '%s\n' "$hash"
      return 0
    fi
  done <"$sums"
  return 0
}

image_sha_expected="$(sums_lookup "$image_name")"
[[ -n "$image_sha_expected" ]] ||
  refuse "$sums has no SHA-256 line for $image_name. Use the SHA256SUMS that came with this image."
raw_sha_expected=""
raw_name="$image_name"
if ((is_zstd)); then
  raw_name="${image_name%.zst}"
  [[ "$raw_name" != "$image_name" ]] && raw_sha_expected="$(sums_lookup "$raw_name")"
else
  raw_sha_expected="$image_sha_expected"
fi

# Uncompressed image size: a .size file written by the build, the zstd frame header, or the
# raw file's own size.
image_bytes=""
if ((is_zstd)); then
  for side in "$image.size" "$(dirname -- "$image")/$raw_name.size"; do
    if [[ -f "$side" ]]; then
      image_bytes="$(tr -d '[:space:]' <"$side")"
      [[ "$image_bytes" =~ ^[0-9]+$ ]] || refuse "$side does not hold a byte count. Download it again."
      break
    fi
  done
  if [[ -z "$image_bytes" ]]; then
    image_bytes="$(zstd -lv -- "$image" 2>/dev/null | sed -n 's/^Decompressed Size:.*(\([0-9][0-9]*\) B)$/\1/p' | head -n1)"
  fi
  [[ "$image_bytes" =~ ^[0-9]+$ ]] ||
    refuse "cannot tell how big $image_name is once decompressed. Put a $raw_name.size file (the byte count) next to it, or decompress it first (zstd -d)."
else
  image_bytes="$(stat -c %s -- "$image")"
fi
((image_bytes > 0)) || refuse "$image_name is empty. Download or build it again."
((image_bytes % 512 == 0)) || refuse "$image_name is not a whole number of 512-byte sectors, so it is not a disk image."

# ---------------------------------------------------------------------------- ASSETS size
# The image's own GPT (its first MiB) says where ASSETS, OUTPUT and root are. With
# --assets-gib larger than the image's ASSETS, everything from OUTPUT's first byte to the
# image's end is written shift_bytes further on (a whole number of MiB, so partitions stay
# aligned). Prints: shift_from shift_bytes assets_new_last_sector image_assets_bytes.
read -r -d '' PY_GPT <<'PY' || true
import struct
import sys
import zlib

head = open(sys.argv[1], "rb").read()
want_gib = int(sys.argv[2])


def fail(msg):
    sys.exit(msg)


if len(head) < 34 * 512:
    fail("the image is too short to hold a partition table")
hdr = head[512:1024]
if hdr[:8] != b"EFI PART":
    fail("the image has no GPT partition table")
hsize = struct.unpack_from("<I", hdr, 12)[0]
crc = struct.unpack_from("<I", hdr, 16)[0]
if not 92 <= hsize <= 512 or zlib.crc32(hdr[:16] + b"\0" * 4 + hdr[20:hsize]) != crc:
    fail("the image's GPT header is damaged (checksum)")
lba, count, esize = struct.unpack_from("<QII", hdr, 72)
ecrc = struct.unpack_from("<I", hdr, 88)[0]
table = head[lba * 512 : lba * 512 + count * esize]
if esize < 128 or len(table) != count * esize or zlib.crc32(table) != ecrc:
    fail("the image's GPT partition entries are damaged (checksum)")
parts = {}
for i in range(count):
    e = table[i * esize : (i + 1) * esize]
    if e[:16] == b"\0" * 16:
        continue
    first, last = struct.unpack_from("<QQ", e, 32)
    name = e[56:128].decode("utf-16-le", "replace").split("\0")[0]
    parts[i + 1] = (first, last, name)
names = {n: parts.get(n, (0, 0, ""))[2] for n in (3, 4, 5)}
if names != {3: "ASSETS", 4: "OUTPUT", 5: "AIRLOCK_ROOT"} or sorted(parts) != [1, 2, 3, 4, 5]:
    fail("the image does not have the AIRLOCK partitions (3 ASSETS, 4 OUTPUT, 5 AIRLOCK_ROOT)")
(a_first, a_last, _), (o_first, o_last, _), (r_first, r_last, _) = parts[3], parts[4], parts[5]
if not a_first <= a_last < o_first <= o_last < r_first <= r_last:
    fail("the image's ASSETS, OUTPUT and root partitions are not in that order")
old = a_last - a_first + 1
want = want_gib * 2097152
if want <= old:
    print(0, 0, a_last, old * 512)
    sys.exit(0)
shift = -(-(want - old) // 2048) * 2048
print(o_first * 512, shift * 512, a_first + want - 1, old * 512)
PY

shift_from=0
shift_bytes=0
assets_new_last=0
image_assets_bytes=0
if ((assets_gib > 0)); then
  head_file="$(mktemp "${TMPDIR:-/tmp}/airlock-flash-head.XXXXXX")"
  if ((is_zstd)); then
    (set +o pipefail; zstd -d -c -q --long=31 -- "$image" 2>/dev/null | head -c 1048576 >"$head_file")
  else
    head -c 1048576 -- "$image" >"$head_file"
  fi
  gpt_out="$(python3 -c "$PY_GPT" "$head_file" "$assets_gib" 2>&1)" || {
    rm -f -- "$head_file"
    refuse "cannot size ASSETS: $gpt_out. Nothing was written."
  }
  rm -f -- "$head_file"
  read -r shift_from shift_bytes assets_new_last image_assets_bytes <<<"$gpt_out"
  if ((shift_bytes == 0)); then
    log "ASSETS is $((image_assets_bytes / 1073741824)) GiB in the image, at least the $assets_gib GiB asked for: left as it is"
  fi
fi

# ---------------------------------------------------------------------------- target
target_in="$target"
if [[ -L "$target" ]]; then
  target="$(readlink -f -- "$target")"
fi
if [[ -b "$target" ]]; then
  target_kind="block"
elif ((test_mode)) && [[ -f "$target" ]]; then
  target_kind="file"
elif [[ -e "$target" ]]; then
  refuse "$target_in is not a drive (block device). Run scripts/flash.sh --list to see the drives."
else
  refuse "$target_in does not exist. Plug in the drive and run scripts/flash.sh --list to find its name."
fi
name="$(basename -- "$target")"
valid_name "$name" || refuse "$target_in has an unexpected name. Use the /dev name shown by --list."

row=""
while IFS=$'\t' read -r r_name r_rest; do
  if [[ "$r_name" == "$name" ]]; then
    row="$r_name"$'\t'"$r_rest"
    break
  fi
done < <(disk_rows)
[[ -n "$row" ]] ||
  refuse "$target_in is not a whole drive (it may be a partition such as sdb1). Pick the drive itself; run scripts/flash.sh --list."
IFS=$'\t' read -r _ t_type t_rm t_hotplug t_tran _ t_model t_serial <<<"$row"
[[ "$t_tran" == "-" ]] && t_tran=""
[[ "$t_model" == "-" ]] && t_model=""
[[ "$t_serial" == "-" ]] && t_serial=""

if [[ "$t_type" != "disk" ]] && ! { ((test_mode)) && [[ "$t_type" == "loop" ]]; }; then
  refuse "$target_in is a $t_type, not a drive. Pick the whole USB drive; run scripts/flash.sh --list."
fi
if ! removable "$t_rm" "$t_hotplug" "$t_tran"; then
  if ((allow_fixed_usb)) && [[ "$t_tran" == "usb" ]]; then
    log "accepting $target_in: on the USB bus but not marked removable (--allow-fixed-usb; its serial is checked below)"
  else
    refuse "$target_in is not a removable drive (RM=0${t_tran:+, bus $t_tran}). This script only writes USB and other removable drives; run scripts/flash.sh --list. A USB hard disk the kernel does not mark removable can be named with --allow-fixed-usb --expect-serial SERIAL."
  fi
fi

roots="$(root_disks || true)"
[[ -n "$roots" ]] ||
  refuse "could not work out which drive holds the running system, so no drive is safe to erase. Run this from a normal Linux install (not a container)."
if grep -qxF -- "$name" <<<"$roots"; then
  refuse "$target_in holds the running system (/). Pick the USB drive instead; run scripts/flash.sh --list."
fi

problems="$(usage_problems "$name")"
if [[ -n "$problems" ]]; then
  refuse "$target_in is in use: $(paste -sd ';' <<<"$problems" | sed 's/;/; /g'). Unmount it (or eject it in the file manager without unplugging) and rerun."
fi

if [[ "$target_kind" == "block" ]]; then
  target_bytes="$(blockdev --getsize64 "$target" 2>/dev/null || true)"
else
  target_bytes="$(stat -c %s -- "$target")"
fi
[[ "$target_bytes" =~ ^[0-9]+$ ]] || refuse "could not read the size of $target_in. Replug the drive and rerun."
need_bytes=$((image_bytes + shift_bytes + headroom_gb * 1000000000 + archive_gib * 1073741824))
if ((archive_gib > 0)) && [[ "$target_kind" != "block" ]]; then
  refuse "--archive-gib needs a block or loop device as the target, not a regular file."
fi
if ((shift_bytes > 0)) && [[ "$target_kind" != "block" ]]; then
  refuse "--assets-gib needs a block or loop device as the target, not a regular file."
fi
if ((target_bytes < need_bytes)); then
  assets_note=""
  ((shift_bytes > 0)) && assets_note=", $(human "$shift_bytes") more for the $assets_gib GiB ASSETS,"
  refuse "$target_in holds $(human "$target_bytes"); the image needs $(human "$image_bytes")$assets_note plus $headroom_gb GB headroom ($(human "$need_bytes")). Use a bigger drive (64 GB or more)."
fi

if ((expect_serial_set)) && [[ "$t_serial" != "$expect_serial" ]]; then
  refuse "$target_in reports serial '${t_serial:-none}', not '$expect_serial'. The drive may have been swapped; choose it again."
fi

[[ -w "$target" ]] || refuse "cannot write to $target_in. Run with sudo."

# ARCHIVE as it is now, for --keep-archive: where it is and that it holds the archive.
part6="${target}6"
[[ "$target" =~ [0-9]$ ]] && part6="${target}p6"
if ((keep_archive)); then
  [[ "$target_kind" == "block" ]] || refuse "--keep-archive needs a block or loop device as the target, not a regular file."
  p6_info="$(sgdisk -i 6 -- "$target" 2>/dev/null || true)"
  keep_start="$(sed -n 's/^First sector: \([0-9]*\).*/\1/p' <<<"$p6_info")"
  keep_last="$(sed -n 's/^Last sector: \([0-9]*\).*/\1/p' <<<"$p6_info")"
  [[ "$keep_start" =~ ^[0-9]+$ && "$keep_last" =~ ^[0-9]+$ ]] ||
    refuse "$target_in has no partition 6 to keep. Flash it with --archive-gib N instead. Nothing was written."
  if ! grep -q "^Partition name: 'ARCHIVE'" <<<"$p6_info" || ! grep -qi 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7' <<<"$p6_info"; then
    refuse "partition 6 of $target_in is not an ARCHIVE partition (basic data, named ARCHIVE). Nothing was written."
  fi
  [[ "$(blkid -p -s TYPE -o value -- "$part6" 2>/dev/null || true)" == exfat &&
    "$(blkid -p -s LABEL -o value -- "$part6" 2>/dev/null || true)" == AIRLOCK-ARC ]] ||
    refuse "partition 6 of $target_in is not an exFAT file system labelled AIRLOCK-ARC. Nothing was written."
  ((image_bytes + shift_bytes <= keep_start * 512)) ||
    refuse "the image ($(human $((image_bytes + shift_bytes))) with ASSETS at its size here) would overwrite ARCHIVE, which starts at $(human $((keep_start * 512))). Nothing was written."
  log "keeping ARCHIVE: sectors $keep_start to $keep_last of $target_in ($(human $(((keep_last - keep_start + 1) * 512))))"
fi

# ---------------------------------------------------------------------------- image hash
log "checking the SHA-256 of $image_name against $(basename -- "$sums")"
image_sha="$(sha256sum -- "$image" | cut -d' ' -f1)"
[[ "$image_sha" == "$image_sha_expected" ]] ||
  refuse "$image_name does not match its SHA256SUMS line (got $image_sha). The download is damaged or altered; download it again."

# ---------------------------------------------------------------------------- confirmation
target_shown="$target_in"
[[ "$target_in" != "$target" ]] && target_shown="$target_in ($target)"
cat >&2 <<EOF

  Drive:     $target_shown
  Model:     ${t_model:-unknown}
  Serial:    ${t_serial:-unknown}
  Size:      $(human "$target_bytes")
  Bus:       ${t_tran:-unknown}
  Image:     $image_name ($(human $((image_bytes + shift_bytes))) when written)

  EVERYTHING ON THIS DRIVE WILL BE ERASED.

EOF
answer=""
if [[ -n "$confirm" ]]; then
  answer="$confirm"
elif ((yes)); then
  refuse "--yes also needs --confirm $name (the drive's name typed back). Nothing was written."
elif [[ -t 0 ]]; then
  read -r -p "Type the drive name ($name) to erase it, or press Enter to stop: " answer || answer=""
else
  refuse "there is no terminal to type the confirmation in. Pass --confirm $name. Nothing was written."
fi
answer="${answer#/dev/}"
if [[ "$answer" != "$name" ]]; then
  [[ -z "$answer" ]] && refuse "stopped: no confirmation was typed. Nothing was written."
  refuse "the confirmation does not match $name. Nothing was written."
fi

# ---------------------------------------------------------------------------- write
work="$(mktemp -d "${TMPDIR:-/tmp}/airlock-flash.XXXXXX")"
hash_pid=""
writing=0
# shellcheck disable=SC2317,SC2329 # called by traps
cleanup() {
  if [[ -n "$hash_pid" ]] && kill -0 "$hash_pid" 2>/dev/null; then kill "$hash_pid" 2>/dev/null || true; fi
  rm -rf -- "$work"
}
# shellcheck disable=SC2317,SC2329 # called by traps
on_signal() {
  if ((writing)); then
    printf '%s: interrupted while writing; %s is incomplete and will not boot. Run flash.sh again.\n' "$prog" "$target_in" >&2
  fi
  exit 1
}
trap cleanup EXIT
trap on_signal INT TERM HUP

read_flags="count_bytes"
if [[ "$target_kind" == "block" ]]; then
  dd_out=(of="$target" bs=4M conv=fsync status=progress oflag=direct)
  read_flags="count_bytes,direct"
else
  # Test mode only: a regular file must not be truncated, so the tests can see that bytes
  # past the image are untouched.
  dd_out=(of="$target" bs=4M "conv=fsync,notrunc" status=progress)
fi

# With --assets-gib: the image up to OUTPUT's first byte in place, the rest shift_bytes on.
write_image() {
  if ((shift_bytes == 0)); then
    dd iflag=fullblock "${dd_out[@]}"
    return
  fi
  dd iflag=fullblock,count_bytes count="$shift_from" "${dd_out[@]}" &&
    dd iflag=fullblock of="$target" bs=4M conv=fsync status=progress oflag=direct,seek_bytes \
      seek=$((shift_from + shift_bytes))
}

log "writing $image_name to $target_in. This takes a while; do not unplug the drive."
writing=1
if ((is_zstd)); then
  mkfifo -- "$work/stream"
  sha256sum <"$work/stream" >"$work/stream.sha256" &
  hash_pid=$!
  set +e
  zstd -d -c -q --long=31 -- "$image" | tee -- "$work/stream" | write_image
  status=("${PIPESTATUS[@]}")
  set -e
  wait "$hash_pid" || die "could not hash the decompressed stream. Run flash.sh again."
  hash_pid=""
  ((status[0] == 0)) || die "zstd could not decompress $image_name (exit ${status[0]}); $target_in is incomplete. Download the image again and rerun."
  ((status[1] == 0 && status[2] == 0)) ||
    die "writing to $target_in failed (dd exit ${status[2]}); the drive is incomplete. Replug it or try another drive, then rerun."
  stream_sha="$(cut -d' ' -f1 <"$work/stream.sha256")"
  if [[ -n "$raw_sha_expected" && "$stream_sha" != "$raw_sha_expected" ]]; then
    die "the decompressed image does not match the SHA-256 listed for $raw_name; $target_in is not usable. Download the image again and rerun."
  fi
  [[ -n "$raw_sha_expected" ]] || raw_sha_expected="$stream_sha"
else
  write_image <"$image" ||
    die "writing to $target_in failed; the drive is incomplete. Replug it or try another drive, then rerun."
fi
sync
writing=0

# ---------------------------------------------------------------------------- read back
log "reading back $(human "$image_bytes") from $target_in to verify"
if [[ "$target_kind" == "block" ]]; then
  blockdev --flushbufs "$target" 2>/dev/null || true
fi
read_back() {
  if ((shift_bytes == 0)); then
    dd if="$target" bs=4M iflag="$read_flags" count="$image_bytes" status=none
    return
  fi
  dd if="$target" bs=4M iflag="$read_flags" count="$shift_from" status=none &&
    dd if="$target" bs=4M iflag="$read_flags,skip_bytes" skip=$((shift_from + shift_bytes)) \
      count=$((image_bytes - shift_from)) status=none
}
readback_sha="$(read_back | sha256sum | cut -d' ' -f1)" ||
  die "could not read $target_in back. Replug it and run flash.sh again."
if [[ "$readback_sha" != "$raw_sha_expected" ]]; then
  die "read-back check failed: $target_in does not hold what was written (got $readback_sha, expected $raw_sha_expected). The drive may be faulty or fake-capacity; try another drive."
fi
log "done: $target_in holds $raw_name and reads back correctly (SHA-256 $readback_sha)."

# ---------------------------------------------------------------------------- ASSETS
# part_dev N: the device node of partition N of the target.
part_dev() { if [[ "$target" =~ [0-9]$ ]]; then printf '%sp%s\n' "$target" "$1"; else printf '%s%s\n' "$target" "$1"; fi; }
gpt_field() { # N FIELD-PREFIX: one value from sgdisk -i N
  sgdisk -i "$1" -- "$target" 2>/dev/null | sed -n "s/^$2: \([^ ]*\).*/\1/p" | head -n1
}
settle_parts() { # N...: wait up to 10 s for these partition nodes, asking the kernel each time
  local n i
  for i in $(seq 1 100); do
    if ((i % 10 == 1)); then
      partx -u -- "$target" >/dev/null 2>&1 || partx -a -- "$target" >/dev/null 2>&1 || true
      udevadm settle 2>/dev/null || true
    fi
    for n in "$@"; do [[ -b "$(part_dev "$n")" ]] || { sleep 0.1; continue 2; }; done
    return 0
  done
  return 1
}
if ((shift_bytes > 0)); then
  shift_sectors=$((shift_bytes / 512))
  log "giving ASSETS $assets_gib GiB on $target_in: OUTPUT and root moved $(human "$shift_bytes") on"
  settle_parts 3 || die "partition 3 of $target_in did not appear after the write. Replug the drive and run flash.sh again."
  assets_uuid="$(blkid -p -s UUID -o value -- "$(part_dev 3)" 2>/dev/null || true)"
  [[ "$assets_uuid" =~ ^[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}$ && "$(blkid -p -s LABEL -o value -- "$(part_dev 3)" 2>/dev/null || true)" == ASSETS ]] ||
    die "the image's ASSETS (partition 3) is not an exFAT file system labelled ASSETS; $target_in was written but ASSETS was not resized. Rebuild the image."
  sgdisk -e -- "$target" >/dev/null || die "sgdisk could not move the backup GPT to the end of $target_in."
  args=()
  declare -A new_first=()
  for n in 3 4 5; do
    first="$(gpt_field "$n" 'First sector')"
    last="$(gpt_field "$n" 'Last sector')"
    code="$(gpt_field "$n" 'Partition GUID code')"
    guid="$(gpt_field "$n" 'Partition unique GUID')"
    flags="$(gpt_field "$n" 'Attribute flags')"
    pname="$(sgdisk -i "$n" -- "$target" | sed -n "s/^Partition name: '\(.*\)'\$/\1/p")"
    [[ "$first" =~ ^[0-9]+$ && "$last" =~ ^[0-9]+$ && -n "$code" && -n "$guid" && "$flags" =~ ^[0-9A-Fa-f]{16}$ ]] ||
      die "could not read partition $n of $target_in; it was written but ASSETS was not resized."
    if ((n == 3)); then
      last="$assets_new_last"
    else
      first=$((first + shift_sectors))
      last=$((last + shift_sectors))
    fi
    new_first[$n]="$first"
    args+=(-n "$n:$first:$last" -t "$n:$code" -u "$n:$guid" -c "$n:$pname")
    for bit in $(seq 0 63); do
      (((16#$flags >> bit) & 1)) && args+=(-A "$n:set:$bit")
    done
  done
  sgdisk -d 3 -d 4 -d 5 "${args[@]}" -- "$target" >/dev/null ||
    die "sgdisk could not rewrite the partition table of $target_in. Run flash.sh again."
  # The kernel cannot move a partition's start in place: drop 3 to 5 and add them from the new
  # table (what replugging does), then check it has them where the table says.
  udevadm settle 2>/dev/null || true
  partx -d --nr 3:5 -- "$target" >/dev/null 2>&1 || true
  partx -a --nr 3:5 -- "$target" >/dev/null 2>&1 || true
  settle_parts 3 4 5 || die "partitions 3 to 5 of $target_in did not come back after the table was rewritten. Replug the drive and run flash.sh again."
  for n in 3 4 5; do
    sys_start="$(cat "/sys/class/block/$(basename -- "$(part_dev "$n")")/start" 2>/dev/null || true)"
    [[ "$sys_start" == "${new_first[$n]}" ]] ||
      die "the kernel still has partition $n of $target_in at sector ${sys_start:-unknown}, not ${new_first[$n]}. Replug the drive and run flash.sh again."
  done
  ((($(blockdev --getsize64 "$(part_dev 3)") + 1048575) / 1048576 >= assets_gib * 1024)) ||
    die "partition 3 of $target_in is smaller than $assets_gib GiB after the table was rewritten."
  [[ "$(blkid -p -s TYPE -o value -- "$(part_dev 5)" 2>/dev/null || true)" == ext4 &&
    "$(blkid -p -s LABEL -o value -- "$(part_dev 5)" 2>/dev/null || true)" == AIRLOCK_ROOT &&
    "$(blkid -p -s LABEL -o value -- "$(part_dev 4)" 2>/dev/null || true)" == OUTPUT ]] ||
    die "OUTPUT or the root partition is not where the new table puts it on $target_in. Run flash.sh again."
  mkfs.exfat -L ASSETS -- "$(part_dev 3)" >/dev/null || die "mkfs.exfat failed on $(part_dev 3)."
  tune.exfat -I "0x${assets_uuid//-/}" -- "$(part_dev 3)" >/dev/null ||
    die "could not give the new ASSETS the image's volume serial $assets_uuid."
  [[ "$(blkid -p -s UUID -o value -- "$(part_dev 3)" 2>/dev/null || true)" == "$assets_uuid" &&
    "$(blkid -p -s LABEL -o value -- "$(part_dev 3)" 2>/dev/null || true)" == ASSETS ]] ||
    die "the new ASSETS on $(part_dev 3) does not have the label ASSETS and serial $assets_uuid."
  log "ASSETS is $(part_dev 3): $assets_gib GiB, empty, exFAT, serial $assets_uuid as in the image"
  printf 'assets_gib=%s\n' "$assets_gib"
fi

# ---------------------------------------------------------------------------- ARCHIVE
# Partition 6 ARCHIVE from sector $1 to $2, after the backup GPT is moved to the drive's end.
make_part6() {
  sgdisk -e -- "$target" >/dev/null || die "sgdisk could not move the backup GPT to the end of $target_in."
  sgdisk -n "6:$1:$2" -t 6:EBD0A0A2-B9E5-4433-87C0-68B6B72699C7 -c 6:ARCHIVE \
    -- "$target" >/dev/null || die "sgdisk could not create partition 6 on $target_in."
  partx -u -- "$target" >/dev/null 2>&1 || partx -a -- "$target" >/dev/null 2>&1 || true
  udevadm settle 2>/dev/null || true
  for _ in $(seq 1 50); do [[ -b "$part6" ]] && break; sleep 0.1; done
}
if ((archive_gib > 0)); then
  log "making partition 6 ARCHIVE ($archive_gib GiB, exFAT AIRLOCK-ARC) at the end of $target_in"
  total_sectors=$((target_bytes / 512))
  last_usable=$((total_sectors - 34))
  archive_start=$(((last_usable + 1 - archive_gib * 2097152) / 2048 * 2048))
  root_end="$(sgdisk -i 5 -- "$target" | sed -n 's/^Last sector: \([0-9]*\).*/\1/p')"
  [[ "$root_end" =~ ^[0-9]+$ ]] || die "could not read partition 5 of $target_in."
  ((archive_start > root_end)) || die "the drive is too small for a $archive_gib GiB ARCHIVE after the system."
  make_part6 "$archive_start" "$last_usable"
  [[ -b "$part6" ]] || die "partition 6 ($part6) did not appear. Replug the drive and run mkfs.exfat -L AIRLOCK-ARC on it."
  mkfs.exfat -L AIRLOCK-ARC -- "$part6" >/dev/null || die "mkfs.exfat failed on $part6."
  log "ARCHIVE is $part6. Fill it on this computer with: scripts/archive_assets.py sync --archive <its mount point>"
  printf 'archive_partition=%s\n' "$part6"
elif ((keep_archive)); then
  log "putting ARCHIVE back at sectors $keep_start to $keep_last of $target_in (not formatted)"
  make_part6 "$keep_start" "$keep_last"
  [[ -b "$part6" ]] || die "partition 6 ($part6) did not appear. Replug the drive; ARCHIVE's data is untouched at sectors $keep_start to $keep_last."
  [[ "$(blkid -p -s TYPE -o value -- "$part6" 2>/dev/null || true)" == exfat &&
    "$(blkid -p -s LABEL -o value -- "$part6" 2>/dev/null || true)" == AIRLOCK-ARC ]] ||
    die "partition 6 ($part6) does not show the AIRLOCK-ARC exFAT file system after the reflash."
  log "ARCHIVE is kept as $part6. Check it with: scripts/archive_assets.py verify --archive <its mount point>"
  printf 'archive_partition=%s\n' "$part6"
fi
log "next: stage tools and models with scripts/fetch-assets.sh, or boot the drive."
printf 'readback_sha256=%s\n' "$readback_sha"
