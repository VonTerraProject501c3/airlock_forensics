#!/usr/bin/env bash
# scripts/flash.sh --archive-gib on a loop device (decision log 2026-11-20): after the write is
# verified, partition 6 ARCHIVE (exFAT, label AIRLOCK-ARC) fills the last N GiB of the drive;
# the drive layout helper accepts it and never touches it; first boot's growpart grows the root
# partition only up to it; a drive too small for the archive is refused before writing; and a
# reflash with --keep-archive puts ARCHIVE back at the same sectors with its files intact.
# shellcheck source=tests/functional/lib.sh
. "$(dirname "$0")/lib.sh"
# shellcheck source=tests/vm/lib/disks.sh
. "$REPO_ROOT/tests/vm/lib/disks.sh"
require_root
require_loop
require_cmd sgdisk partx blkid mkfs.ext4 mkfs.vfat mkfs.exfat growpart python3 jq

export AIRLOCK_FLASH_TEST=1
flash="$REPO_ROOT/scripts/flash.sh"
helper=(python3 "$REPO_ROOT/ansible/roles/base/files/airlock_partition_layout.py")

# A small AIRLOCK-shaped image: the five partitions, named, typed and formatted.
img="$TEST_TMP/airlock-test.raw"
airlock_mini_layout_disk "$img" 160
dev="$(airlock_loop_attach "$img")" || fail "could not attach $img"
mkfs.vfat -n EFI "${dev}p2" >/dev/null
mkfs.exfat -L ASSETS "${dev}p3" >/dev/null
mkfs.exfat -L OUTPUT "${dev}p4" >/dev/null
mkfs.ext4 -q -F -L AIRLOCK_ROOT "${dev}p5"
run "${helper[@]}" --root-source "${dev}p5" --check
assert_eq "$RC" 0 "the test image has the AIRLOCK layout: $OUT"
airlock_loop_detach "$dev"
(cd "$TEST_TMP" && sha256sum airlock-test.raw >SHA256SUMS)

# The "drive": a 2 GiB loop device, so 1 GiB of ARCHIVE fits after the 160 MiB image.
drive="$TEST_TMP/drive.raw"
truncate -s 2G "$drive"
tgt="$(airlock_loop_attach "$drive")" || fail "could not attach $drive"
# shellcheck disable=SC2317 # run by on_exit
detach() { airlock_loop_detach "$tgt"; }
on_exit detach
name="$(basename "$tgt")"
# flash.sh writes only removable USB disks: report this loop device as one (as build.yml does);
# every other device is reported as it is.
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

run "$flash" --image "$img" --target "$tgt" --yes --confirm "$name" --headroom-gb 0 --keep-archive
assert_eq "$RC" 3 "--keep-archive on a drive with no ARCHIVE is refused: $OUT"
assert_contains "$OUT" "has no partition 6 to keep"
run "$flash" --image "$img" --target "$tgt" --yes --confirm "$name" --keep-archive --archive-gib 1
assert_eq "$RC" 2 "--keep-archive with --archive-gib is a usage error: $OUT"

run "$flash" --image "$img" --target "$tgt" --yes --confirm "$name" --headroom-gb 0 --archive-gib 4
assert_eq "$RC" 3 "a drive too small for the ARCHIVE is refused: $OUT"
assert_eq "$(blkid -p -s PTTYPE -o value "$tgt" 2>/dev/null || true)" "" "nothing written"

run "$flash" --image "$img" --target "$tgt" --yes --confirm "$name" --headroom-gb 0 --archive-gib 1
assert_eq "$RC" 0 "flash with --archive-gib: $OUT"
assert_contains "$OUT" "reads back correctly"
assert_contains "$OUT" "archive_partition=${tgt}p6"
partx -u "$tgt" 2>/dev/null || true
assert_eq "$(sgdisk -i 6 "$tgt" | sed -n "s/^Partition name: '\(.*\)'/\1/p")" ARCHIVE "partition 6 is named ARCHIVE"
assert_eq "$(sgdisk -i 6 "$tgt" | grep -c 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7')" 1 "ARCHIVE is basic data"
assert_eq "$(blkid -p -s TYPE -o value "${tgt}p6")" exfat "ARCHIVE is exFAT"
assert_eq "$(blkid -p -s LABEL -o value "${tgt}p6")" AIRLOCK-ARC "ARCHIVE label"
size6=$(($(blockdev --getsize64 "${tgt}p6") / 1048576))
((size6 >= 1020 && size6 <= 1024)) || fail "ARCHIVE is $size6 MiB, expected about 1024"

# The layout helper accepts six partitions with ARCHIVE last and never changes ARCHIVE.
before="$(sgdisk -i 6 "$tgt")"
run "${helper[@]}" --root-source "${tgt}p5" --json
assert_eq "$RC" 0 "layout with ARCHIVE: $OUT"
json="$(printf '%s\n' "$OUT" | grep '^{')"
assert_eq "$(jq -r '[.partitions[].name] | join(",")' <<<"$json")" "BIOSBOOT,EFI,ASSETS,OUTPUT,AIRLOCK_ROOT,ARCHIVE"
assert_eq "$(jq -r .changed <<<"$json")" false "nothing to fix"
exfatlabel "${tgt}p6" OTHER >/dev/null
run "${helper[@]}" --root-source "${tgt}p5"
assert_eq "$RC" 1 "a relabelled ARCHIVE is reported"
assert_contains "$OUT" "partition 6 is labelled 'OTHER', expected 'AIRLOCK-ARC'"
assert_eq "$(blkid -p -s LABEL -o value "${tgt}p6")" OTHER "and left alone (never relabelled)"
assert_eq "$(sgdisk -i 6 "$tgt")" "$before" "ARCHIVE's GPT entry untouched"
exfatlabel "${tgt}p6" AIRLOCK-ARC >/dev/null

# First boot grows root into the gap, up to ARCHIVE and no further.
root_before=$(blockdev --getsize64 "${tgt}p5")
run growpart "$tgt" 5
assert_eq "$RC" 0 "growpart root: $OUT"
partx -u "$tgt" 2>/dev/null || true
root_end="$(sgdisk -i 5 "$tgt" | sed -n 's/^Last sector: \([0-9]*\).*/\1/p')"
arch_start="$(sgdisk -i 6 "$tgt" | sed -n 's/^First sector: \([0-9]*\).*/\1/p')"
(($(blockdev --getsize64 "${tgt}p5") > root_before)) || fail "root did not grow"
((root_end < arch_start)) || fail "root grew into ARCHIVE ($root_end >= $arch_start)"
assert_eq "$(blkid -p -s LABEL -o value "${tgt}p6")" AIRLOCK-ARC "ARCHIVE intact after growpart"

# A reflash with --keep-archive rewrites the system and keeps ARCHIVE's sectors and files.
mnt="$TEST_TMP/arc"
mkdir -p "$mnt"
mount -t exfat "${tgt}p6" "$mnt"
printf 'kept\n' >"$mnt/marker.txt"
umount "$mnt"
p6_before="$(sgdisk -i 6 "$tgt" | grep -E '^(First|Last) sector')"
run "$flash" --image "$img" --target "$tgt" --yes --confirm "$name" --headroom-gb 0 --keep-archive
assert_eq "$RC" 0 "reflash with --keep-archive: $OUT"
assert_contains "$OUT" "reads back correctly"
assert_contains "$OUT" "archive_partition=${tgt}p6"
partx -u "$tgt" 2>/dev/null || true
assert_eq "$(sgdisk -i 6 "$tgt" | grep -E '^(First|Last) sector')" "$p6_before" "ARCHIVE at the same sectors"
assert_eq "$(sgdisk -i 6 "$tgt" | sed -n "s/^Partition name: '\(.*\)'/\1/p")" ARCHIVE "still named ARCHIVE"
root_now=$(blockdev --getsize64 "${tgt}p5")
((root_now < $(blockdev --getsize64 "${tgt}p6"))) || fail "root is back to the image's size"
mount -t exfat -o ro "${tgt}p6" "$mnt"
assert_eq "$(cat "$mnt/marker.txt")" kept "ARCHIVE's files survive the reflash"
umount "$mnt"
run "${helper[@]}" --root-source "${tgt}p5" --check
assert_eq "$RC" 0 "the reflashed drive has the AIRLOCK layout with ARCHIVE: $OUT"

# An image that would reach into ARCHIVE is refused before writing.
big="$TEST_TMP/big/airlock-test.raw"
mkdir -p "$(dirname "$big")"
cp --sparse=always "$img" "$big"
truncate -s 1900M "$big"
(cd "$(dirname "$big")" && sha256sum airlock-test.raw >SHA256SUMS)
run "$flash" --image "$big" --target "$tgt" --yes --confirm "$name" --headroom-gb 0 --keep-archive
assert_eq "$RC" 3 "an image overlapping ARCHIVE is refused: $OUT"
assert_contains "$OUT" "would overwrite ARCHIVE"
mount -t exfat -o ro "${tgt}p6" "$mnt"
assert_eq "$(cat "$mnt/marker.txt")" kept "nothing written"
umount "$mnt"

pass "flash --archive-gib: ARCHIVE made last, accepted and left alone, root grows up to it; --keep-archive keeps it"
