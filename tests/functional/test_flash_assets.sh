#!/usr/bin/env bash
# scripts/flash.sh --assets-gib on a loop device (task 4H.11): ASSETS gets the size asked for on
# the drive. OUTPUT and root are written further on and read back with the rest of the image;
# the partition table keeps every partition's GUID, name and type; ASSETS is made again, empty,
# with the image's label and volume serial (the image's fstab mounts it by that UUID); the
# layout helper accepts the result; ARCHIVE (--archive-gib, --keep-archive) still goes after
# root. Refused before writing: a drive too small for the larger ASSETS, an image whose GPT is
# damaged or lacks the AIRLOCK partitions, and a regular file as the target.
# shellcheck source=tests/functional/lib.sh
. "$(dirname "$0")/lib.sh"
# shellcheck source=tests/vm/lib/disks.sh
. "$REPO_ROOT/tests/vm/lib/disks.sh"
require_root
require_loop
require_cmd sgdisk partx blkid mkfs.ext4 mkfs.vfat mkfs.exfat tune.exfat zstd python3 jq

export AIRLOCK_FLASH_TEST=1
flash="$REPO_ROOT/scripts/flash.sh"
helper=(python3 "$REPO_ROOT/ansible/roles/base/files/airlock_partition_layout.py")
mnt="$TEST_TMP/mnt"
mkdir -p "$mnt"

# A small AIRLOCK-shaped image (ASSETS 8 MiB) with a file on OUTPUT and on root, so the moved
# partitions can be read back.
img="$TEST_TMP/img/airlock-test.raw"
mkdir -p "$(dirname "$img")"
airlock_mini_layout_disk "$img" 160
dev="$(airlock_loop_attach "$img")" || fail "could not attach $img"
mkfs.vfat -n EFI "${dev}p2" >/dev/null
mkfs.exfat -L ASSETS "${dev}p3" >/dev/null
mkfs.exfat -L OUTPUT "${dev}p4" >/dev/null
mkfs.ext4 -q -F -L AIRLOCK_ROOT "${dev}p5"
mount "${dev}p4" "$mnt" && printf 'output\n' >"$mnt/out.txt" && umount "$mnt"
mount "${dev}p5" "$mnt" && printf 'root\n' >"$mnt/root.txt" && umount "$mnt"
assets_uuid="$(blkid -p -s UUID -o value "${dev}p3")"
output_uuid="$(blkid -p -s UUID -o value "${dev}p4")"
root_uuid="$(blkid -p -s UUID -o value "${dev}p5")"
partuuids() { local d="$1" n; for n in 1 2 3 4 5; do sgdisk -i "$n" "$d" | sed -n 's/^Partition unique GUID: //p'; done; }
image_partuuids="$(partuuids "$img")"
root_start_img="$(sgdisk -i 5 "$img" | sed -n 's/^First sector: \([0-9]*\).*/\1/p')"
airlock_loop_detach "$dev"
zstd -q -3 "$img" -o "$img.zst"
(cd "$(dirname "$img")" && sha256sum airlock-test.raw airlock-test.raw.zst >SHA256SUMS)

# The "drive": a 3 GiB loop device reported as a removable USB disk.
drive="$TEST_TMP/drive.raw"
truncate -s 3G "$drive"
tgt="$(airlock_loop_attach "$drive")" || fail "could not attach $drive"
# shellcheck disable=SC2317 # run by on_exit
detach() { umount "$mnt" 2>/dev/null || true; airlock_loop_detach "$tgt"; }
on_exit detach
name="$(basename "$tgt")"
mkdir -p "$TEST_TMP/wrap"
cat >"$TEST_TMP/wrap/lsblk" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ " $* " == *" -d "* && " $* " == *" -J "* ]]; then
  /usr/bin/lsblk "$@" | python3 -c '
import json, os, sys
d = json.load(sys.stdin)
for n in d.get("blockdevices") or []:
    if n.get("name") == os.environ["LOOP_NAME"]:
        n.update(rm=True, tran="usb", serial="TESTLOOP1", model="Test Loop Drive")
json.dump(d, sys.stdout)'
else
  exec /usr/bin/lsblk "$@"
fi
EOF
chmod 0755 "$TEST_TMP/wrap/lsblk"
export PATH="$TEST_TMP/wrap:$PATH" LOOP_NAME="$name"
f=(--target "$tgt" --yes --confirm "$name" --headroom-gb 0)

# check_drive: ASSETS 1 GiB, empty, the image's label and serial; OUTPUT and root moved intact
# with their UUIDs; every partition GUID as in the image; the layout helper is satisfied.
check_drive() {
  partx -u "$tgt" 2>/dev/null || true
  local size3
  size3=$(($(blockdev --getsize64 "${tgt}p3") / 1048576))
  assert_eq "$size3" 1024 "ASSETS is 1 GiB"
  assert_eq "$(blkid -p -s TYPE -o value "${tgt}p3")" exfat "ASSETS is exFAT"
  assert_eq "$(blkid -p -s LABEL -o value "${tgt}p3")" ASSETS "ASSETS label"
  assert_eq "$(blkid -p -s UUID -o value "${tgt}p3")" "$assets_uuid" "ASSETS keeps the image's serial (fstab mounts it by UUID)"
  mount -o ro "${tgt}p3" "$mnt"
  assert_eq "$(find "$mnt" -mindepth 1 | wc -l)" 0 "ASSETS is empty"
  umount "$mnt"
  assert_eq "$(blkid -p -s UUID -o value "${tgt}p4")" "$output_uuid" "OUTPUT's file system moved intact"
  assert_eq "$(blkid -p -s UUID -o value "${tgt}p5")" "$root_uuid" "root's file system moved intact"
  mount -o ro "${tgt}p4" "$mnt" && assert_eq "$(cat "$mnt/out.txt")" output "OUTPUT's file" && umount "$mnt"
  mount -o ro "${tgt}p5" "$mnt" && assert_eq "$(cat "$mnt/root.txt")" root "root's file" && umount "$mnt"
  assert_eq "$(partuuids "$tgt")" "$image_partuuids" "every partition keeps its GUID"
  local root_start
  root_start="$(sgdisk -i 5 "$tgt" | sed -n 's/^First sector: \([0-9]*\).*/\1/p')"
  assert_eq "$(((root_start - root_start_img) % 2048))" 0 "root stays MiB-aligned"
  ((root_start > root_start_img)) || fail "root was not moved on ($root_start)"
  run sgdisk -v "$tgt"
  assert_contains "$OUT" "No problems found" "the partition table is sound"
  run "${helper[@]}" --root-source "${tgt}p5" --check
  assert_eq "$RC" 0 "the layout helper accepts the drive: $OUT"
}

# Refusals, before anything is written.
run "$flash" --image "$img.zst" "${f[@]}" --assets-gib 4
assert_eq "$RC" 3 "a drive too small for the larger ASSETS is refused: $OUT"
assert_contains "$OUT" "more for the 4 GiB ASSETS"
run "$flash" --image "$img.zst" "${f[@]}" --assets-gib x
assert_eq "$RC" 2 "--assets-gib takes a number: $OUT"
bad="$TEST_TMP/bad/airlock-test.raw"
mkdir -p "$(dirname "$bad")"
cp --sparse=always "$img" "$bad"
printf 'X' | dd of="$bad" bs=1 seek=600 conv=notrunc status=none # inside the GPT header
(cd "$(dirname "$bad")" && sha256sum airlock-test.raw >SHA256SUMS)
run "$flash" --image "$bad" "${f[@]}" --assets-gib 1
assert_eq "$RC" 3 "a damaged GPT is refused: $OUT"
assert_contains "$OUT" "GPT header is damaged"
cp --sparse=always "$img" "$bad"
sgdisk -c 3:DATA "$bad" >/dev/null
(cd "$(dirname "$bad")" && sha256sum airlock-test.raw >SHA256SUMS)
run "$flash" --image "$bad" "${f[@]}" --assets-gib 1
assert_eq "$RC" 3 "an image without the AIRLOCK partitions is refused: $OUT"
assert_contains "$OUT" "does not have the AIRLOCK partitions"
file_tgt="$TEST_TMP/file-target.raw"
truncate -s 3G "$file_tgt"
run "$flash" --image "$img.zst" --target "$file_tgt" --yes --confirm file-target.raw --headroom-gb 0 --assets-gib 1
assert_eq "$RC" 3 "a regular file target is refused with --assets-gib: $OUT"
assert_eq "$(blkid -p -s PTTYPE -o value "$tgt" 2>/dev/null || true)" "" "nothing written by any refusal"

# The compressed image, ASSETS made 1 GiB.
run "$flash" --image "$img.zst" "${f[@]}" --assets-gib 1
assert_eq "$RC" 0 "flash .zst with --assets-gib 1: $OUT"
assert_contains "$OUT" "reads back correctly"
assert_contains "$OUT" "assets_gib=1"
check_drive

# The raw image, with a new ARCHIVE after the moved root.
run "$flash" --image "$img" "${f[@]}" --assets-gib 1 --archive-gib 1
assert_eq "$RC" 0 "flash raw with --assets-gib 1 --archive-gib 1: $OUT"
assert_contains "$OUT" "archive_partition=${tgt}p6"
check_drive
root_end="$(sgdisk -i 5 "$tgt" | sed -n 's/^Last sector: \([0-9]*\).*/\1/p')"
arch_start="$(sgdisk -i 6 "$tgt" | sed -n 's/^First sector: \([0-9]*\).*/\1/p')"
((root_end < arch_start)) || fail "ARCHIVE is not after the moved root"
mount -t exfat "${tgt}p6" "$mnt" && printf 'kept\n' >"$mnt/marker.txt" && umount "$mnt"

# A reflash keeping ARCHIVE, with the larger ASSETS again.
run "$flash" --image "$img.zst" "${f[@]}" --assets-gib 1 --keep-archive
assert_eq "$RC" 0 "reflash with --assets-gib 1 --keep-archive: $OUT"
check_drive
mount -o ro -t exfat "${tgt}p6" "$mnt"
assert_eq "$(cat "$mnt/marker.txt")" kept "ARCHIVE's files survive"
umount "$mnt"
run "$flash" --image "$img.zst" "${f[@]}" --assets-gib 2 --keep-archive
assert_eq "$RC" 3 "an ASSETS that would reach ARCHIVE is refused: $OUT"
assert_contains "$OUT" "would overwrite ARCHIVE"

pass "flash --assets-gib: ASSETS sized on the drive, OUTPUT and root moved intact and verified, IDs kept"
