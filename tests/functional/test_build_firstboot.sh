#!/usr/bin/env bash
# airlock-firstboot (task 1.10) on a loop disk that is larger than the image it holds:
# commits a machine ID, moves the backup GPT, grows partition 5 to the end of the disk,
# grows ext4 to fill it, and writes its done-marker. A second run changes nothing. On a disk
# with room (sizes scaled down through the environment), root gets its share and OUTPUT is made
# again after it, filling the rest, with fstab following its new UUID; an OUTPUT that already
# holds a file is never moved. An old OUTPUT that is held open for a while is waited for, and
# one held for too long fails first boot, which then finishes on the next boot.
# (Online resize of a mounted root is checked in the booted image: tests/goss/base.yaml root-grown.)
# shellcheck source=tests/functional/lib.sh
. "$(dirname "$0")/lib.sh"
# shellcheck source=tests/vm/lib/disks.sh
. "$REPO_ROOT/tests/vm/lib/disks.sh"
require_loop
require_cmd sgdisk partx growpart resize2fs e2fsck dumpe2fs mkfs.ext4 mkfs.exfat blkid

fb="$REPO_ROOT/ansible/roles/base/files/airlock-firstboot"
img="$TEST_TMP/disk.raw"
airlock_mini_layout_disk "$img" 128
truncate -s +96M "$img" # flashed onto a bigger drive: free space after the root partition
dev="$(airlock_loop_attach "$img")" || fail "could not attach $img"
# shellcheck disable=SC2317 # run by on_exit
detach() { airlock_loop_detach "$dev"; }
on_exit detach
mkfs.ext4 -q -F -L AIRLOCK_ROOT "${dev}p5"
fs_bytes() { dumpe2fs -h "${dev}p5" 2>/dev/null | awk -F: '/^Block count/ {c=$2} /^Block size/ {s=$2} END {print c*s}'; }
before_fs="$(fs_bytes)"
end_before="$(sgdisk -i 5 "$img" | awk '/^Last sector/ {print $3}')"

# Machine ID: empty file in a fake root, as the published image ships it.
sysroot="$TEST_TMP/sysroot"
mkdir -p "$sysroot/etc"
: >"$sysroot/etc/machine-id"
if ! command -v systemd-machine-id-setup >/dev/null 2>&1; then
  # shellcheck disable=SC2016 # expanded by the stub, not here
  stub systemd-machine-id-setup 'root=${1#--root=}; printf "%032x\n" 42 >"$root/etc/machine-id"'
fi

AIRLOCK_SYSROOT="$sysroot" AIRLOCK_STATE_DIR="$TEST_TMP/state" run "$fb" --root-source "${dev}p5" --no-disable
assert_eq "$RC" 0 "first boot: $OUT"
grep -Eq '^[0-9a-f]{32}$' "$sysroot/etc/machine-id" || fail "machine ID not written"
assert_file "$TEST_TMP/state/firstboot.done"
end_after="$(sgdisk -i 5 "$img" | awk '/^Last sector/ {print $3}')"
last_usable="$(sgdisk -p "$img" | awk '/last usable sector is/ {print $NF}')"
((end_after > end_before)) || fail "partition 5 did not grow ($end_before -> $end_after)"
assert_eq "$end_after" "$last_usable" "partition 5 ends at the last usable sector"
after_fs="$(fs_bytes)"
((after_fs > before_fs + 64 * 1024 * 1024)) || fail "filesystem did not grow ($before_fs -> $after_fs)"
part_bytes="$(blockdev --getsize64 "${dev}p5")"
(((part_bytes - after_fs) < 4 * 1024 * 1024)) || fail "filesystem does not fill the partition"
sgdisk -v "$img" 2>&1 | grep -q 'No problems found' || fail "GPT has problems after growing"

# Second boot (if the unit ever ran again): nothing to do, still succeeds.
id_before="$(cat "$sysroot/etc/machine-id")"
AIRLOCK_SYSROOT="$sysroot" AIRLOCK_STATE_DIR="$TEST_TMP/state" run "$fb" --root-source "${dev}p5" --no-disable
assert_eq "$RC" 0 "second run"
assert_contains "$OUT" "already fills the drive"
assert_eq "$(cat "$sysroot/etc/machine-id")" "$id_before" "machine ID kept"

# Not a partition: refused with a clear line.
run "$fb" --root-source "$dev" --skip-machine-id --no-disable
assert_eq "$RC" 1 "whole disk refused"
assert_contains "$OUT" "is not a partition"

# A drive with room: root 96 MiB (the scaled-down maximum), OUTPUT moved after it.
sizes=(AIRLOCK_ROOT_MIN_MIB=64 AIRLOCK_ROOT_MAX_MIB=96 AIRLOCK_OUTPUT_MIN_MIB=16)
img2="$TEST_TMP/big.raw"
airlock_mini_layout_disk "$img2" 128
truncate -s +160M "$img2"
dev2="$(airlock_loop_attach "$img2")" || fail "could not attach $img2"
# shellcheck disable=SC2317 # run by on_exit
detach2() { airlock_loop_detach "$dev2"; }
on_exit detach2
mkfs.ext4 -q -F -L AIRLOCK_ROOT "${dev2}p5"
mkfs.exfat -L OUTPUT "${dev2}p4" >/dev/null
old_uuid="$(blkid -o value -s UUID "${dev2}p4")"
guid5="$(sgdisk -i 5 "$img2" | awk '/^Partition unique GUID/ {print $4}')"
sys2="$TEST_TMP/sys2"
mkdir -p "$sys2/etc"
printf 'UUID=%s /srv/airlock/output exfat rw,nofail 0 0\n' "$old_uuid" >"$sys2/etc/fstab"
run env "${sizes[@]}" AIRLOCK_SYSROOT="$sys2" AIRLOCK_STATE_DIR="$TEST_TMP/state2" \
  AIRLOCK_OUTPUT_DIR=/srv/airlock/output "$fb" --root-source "${dev2}p5" --no-disable --skip-machine-id
assert_eq "$RC" 0 "first boot with room: $OUT"
assert_contains "$OUT" "OUTPUT moved after it"
# blockdev takes no "--"; its error went unseen (size_output runs under an if, so no errexit).
assert_not_contains "$OUT" "Unknown command" "every helper took its arguments"
info() { sgdisk -i "$2" "$img2" | awk -v k="$1" -F': ' '$1 == k {print $2}' | awk '{print $1}'; }
r_first="$(info "First sector" 5)"
r_last="$(info "Last sector" 5)"
o_first="$(info "First sector" 4)"
o_last="$(info "Last sector" 4)"
last_usable="$(sgdisk -p "$img2" | awk '/last usable sector is/ {print $NF}')"
assert_eq "$(((r_last - r_first + 1) * 512 / 1048576))" "96" "root partition MiB"
assert_eq "$o_first" "$((r_last + 1))" "OUTPUT starts right after root"
assert_eq "$o_last" "$last_usable" "OUTPUT ends at the last usable sector"
assert_eq "$(info "Partition unique GUID" 5)" "$guid5" "root keeps its partition GUID"
assert_eq "$(sgdisk -i 4 "$img2" | awk -F"'" '/^Partition name/ {print $2}')" "OUTPUT" "OUTPUT name"
assert_contains "$(sgdisk -i 4 "$img2")" "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" "OUTPUT type"
assert_eq "$(sgdisk -i 5 "$img2" | awk -F"'" '/^Partition name/ {print $2}')" "AIRLOCK_ROOT" "root name"
assert_eq "$(blkid -o value -s TYPE "${dev2}p4")" "exfat" "OUTPUT filesystem"
assert_eq "$(blkid -o value -s LABEL "${dev2}p4")" "OUTPUT" "OUTPUT label"
new_uuid="$(blkid -o value -s UUID "${dev2}p4")"
assert_ne "$new_uuid" "$old_uuid" "a new OUTPUT filesystem"
assert_eq "$(cat "$sys2/etc/fstab")" "UUID=$new_uuid /srv/airlock/output exfat rw,nofail 0 0" "fstab"
(($(blockdev --getsize64 "${dev2}p4") > 100 * 1048576)) || fail "OUTPUT is not the rest of the disk"
fs2="$(dumpe2fs -h "${dev2}p5" 2>/dev/null | awk -F: '/^Block count/ {c=$2} /^Block size/ {s=$2} END {print c*s}')"
(((96 * 1048576 - fs2) < 4 * 1048576)) || fail "root filesystem does not fill its partition ($fs2)"
sgdisk -v "$img2" 2>&1 | grep -q 'No problems found' || fail "GPT has problems after the move"
# Second run: OUTPUT already follows root; nothing changes.
run env "${sizes[@]}" AIRLOCK_SYSROOT="$sys2" AIRLOCK_STATE_DIR="$TEST_TMP/state2" \
  AIRLOCK_OUTPUT_DIR=/srv/airlock/output "$fb" --root-source "${dev2}p5" --no-disable --skip-machine-id
assert_eq "$RC" 0 "second run with room: $OUT"
assert_contains "$OUT" "already follows the root partition"
assert_eq "$(blkid -o value -s UUID "${dev2}p4")" "$new_uuid" "OUTPUT not made again"

# An OUTPUT that holds a file is kept where it is, and root fills the drive.
img3="$TEST_TMP/kept.raw"
airlock_mini_layout_disk "$img3" 128
truncate -s +160M "$img3"
dev3="$(airlock_loop_attach "$img3")" || fail "could not attach $img3"
# shellcheck disable=SC2317 # run by on_exit
detach3() { airlock_loop_detach "$dev3"; }
on_exit detach3
mkfs.ext4 -q -F -L AIRLOCK_ROOT "${dev3}p5"
mkfs.exfat -L OUTPUT "${dev3}p4" >/dev/null
mnt3="$TEST_TMP/mnt3"
mkdir -p "$mnt3"
mount "${dev3}p4" "$mnt3"
echo kept >"$mnt3/case.txt"
umount "$mnt3"
kept_uuid="$(blkid -o value -s UUID "${dev3}p4")"
run env "${sizes[@]}" AIRLOCK_SYSROOT="$TEST_TMP/sys3" AIRLOCK_STATE_DIR="$TEST_TMP/state3" \
  "$fb" --root-source "${dev3}p5" --no-disable --skip-machine-id
assert_eq "$RC" 0 "first boot, OUTPUT not empty: $OUT"
assert_contains "$OUT" "OUTPUT already holds files"
assert_eq "$(blkid -o value -s UUID "${dev3}p4")" "$kept_uuid" "OUTPUT kept"
assert_eq "$(sgdisk -i 5 "$img3" | awk '/^Last sector/ {print $3}')" \
  "$(sgdisk -p "$img3" | awk '/last usable sector is/ {print $NF}')" "root fills the drive"

# Something holds the old OUTPUT open while the table is written (udev reading it, on a slow
# drive): the kernel keeps the old partition until it is free. First boot waits and tries again,
# and what the new place already holds (left from an earlier use of the drive) is not kept.
img4="$TEST_TMP/busy.raw"
airlock_mini_layout_disk "$img4" 128
truncate -s +160M "$img4"
dev4="$(airlock_loop_attach "$img4")" || fail "could not attach $img4"
# shellcheck disable=SC2317 # run by on_exit
detach4() { airlock_loop_detach "$dev4"; }
on_exit detach4
mkfs.ext4 -q -F -L AIRLOCK_ROOT "${dev4}p5"
mkfs.exfat -L OUTPUT "${dev4}p4" >/dev/null
old4="$(blkid -p -o value -s UUID "${dev4}p4")"
# A leftover filesystem where OUTPUT will start (root's first sector + 96 MiB), smaller than it.
new_start="$(($(sgdisk -i 5 "$img4" | awk '/^First sector/ {print $3}') * 512 + 96 * 1048576))"
stale="$(losetup --find --show --offset "$new_start" --sizelimit $((32 * 1048576)) "$img4")"
mkfs.exfat -L OUTPUT "$stale" >/dev/null
stale_uuid="$(blkid -p -o value -s UUID "$stale")"
losetup -d "$stale"
sys4="$TEST_TMP/sys4"
mkdir -p "$sys4/etc"
printf 'UUID=%s /srv/airlock/output exfat rw,nofail 0 0\n' "$old4" >"$sys4/etc/fstab"
# The background sleep inherits the open partition and holds it for 4 seconds.
exec 8<"${dev4}p4"
sleep 4 &
exec 8<&-
run env "${sizes[@]}" AIRLOCK_SYSROOT="$sys4" AIRLOCK_STATE_DIR="$TEST_TMP/state4" \
  AIRLOCK_OUTPUT_DIR=/srv/airlock/output "$fb" --root-source "${dev4}p5" --no-disable --skip-machine-id
wait
assert_eq "$RC" 0 "first boot, old OUTPUT busy for a while: $OUT"
uuid4="$(blkid -p -o value -s UUID "${dev4}p4")"
assert_ne "$uuid4" "$old4" "the old OUTPUT filesystem is not the one in use"
assert_ne "$uuid4" "$stale_uuid" "a leftover filesystem at the new place is not kept"
assert_eq "$(cat "$sys4/etc/fstab")" "UUID=$uuid4 /srv/airlock/output exfat rw,nofail 0 0" "fstab names the new OUTPUT"
assert_eq "$(($(cat "/sys/class/block/$(basename "$dev4")p4/start") * 512))" "$new_start" "the kernel has the moved OUTPUT"
mkdir -p "$TEST_TMP/mnt4"
mount -o ro "${dev4}p4" "$TEST_TMP/mnt4" || fail "the new OUTPUT does not mount"
(($(df -B1 --output=size "$TEST_TMP/mnt4" | tail -n1) > 100 * 1048576)) || fail "the new OUTPUT filesystem does not fill its partition"
umount "$TEST_TMP/mnt4"
[[ ! -e "$TEST_TMP/state4/firstboot-output-move" ]] || fail "the move marker was left behind"

# Held open for longer than first boot waits: it fails without marking itself done and changes
# no fstab line; the next boot (kernel reads the table afresh) finishes the move.
img5="$TEST_TMP/held.raw"
airlock_mini_layout_disk "$img5" 128
truncate -s +160M "$img5"
dev5="$(airlock_loop_attach "$img5")" || fail "could not attach $img5"
# shellcheck disable=SC2317 # run by on_exit
detach5() { airlock_loop_detach "$dev5"; }
on_exit detach5
mkfs.ext4 -q -F -L AIRLOCK_ROOT "${dev5}p5"
mkfs.exfat -L OUTPUT "${dev5}p4" >/dev/null
old5="$(blkid -p -o value -s UUID "${dev5}p4")"
sys5="$TEST_TMP/sys5"
mkdir -p "$sys5/etc"
printf 'UUID=%s /srv/airlock/output exfat rw,nofail 0 0\n' "$old5" >"$sys5/etc/fstab"
exec 8<"${dev5}p4"
sleep 8 &
exec 8<&-
run env "${sizes[@]}" AIRLOCK_REREAD_TRIES=2 AIRLOCK_SYSROOT="$sys5" AIRLOCK_STATE_DIR="$TEST_TMP/state5" \
  AIRLOCK_OUTPUT_DIR=/srv/airlock/output "$fb" --root-source "${dev5}p5" --no-disable --skip-machine-id
assert_eq "$RC" 1 "first boot, old OUTPUT held open: $OUT"
assert_contains "$OUT" "Restart the computer"
[[ ! -e "$TEST_TMP/state5/firstboot.done" ]] || fail "first boot marked itself done after a failed move"
assert_eq "$(cat "$sys5/etc/fstab")" "UUID=$old5 /srv/airlock/output exfat rw,nofail 0 0" "fstab untouched"
wait
partx -d --nr 4 "$dev5" && partx -a --nr 4 "$dev5" # what a restart does
run env "${sizes[@]}" AIRLOCK_SYSROOT="$sys5" AIRLOCK_STATE_DIR="$TEST_TMP/state5" \
  AIRLOCK_OUTPUT_DIR=/srv/airlock/output "$fb" --root-source "${dev5}p5" --no-disable --skip-machine-id
assert_eq "$RC" 0 "the next boot finishes: $OUT"
assert_contains "$OUT" "already follows the root partition"
uuid5="$(blkid -p -o value -s UUID "${dev5}p4")"
assert_ne "$uuid5" "$old5" "a new OUTPUT filesystem after the restart"
assert_eq "$(cat "$sys5/etc/fstab")" "UUID=$uuid5 /srv/airlock/output exfat rw,nofail 0 0" "fstab after the restart"
assert_file "$TEST_TMP/state5/firstboot.done"

# The unit runs once: the done-marker condition and the program path match the role.
unit="$REPO_ROOT/ansible/roles/base/files/airlock-firstboot.service"
assert_contains "$(cat "$unit")" "ConditionPathExists=!/var/lib/airlock/firstboot.done"
assert_contains "$(cat "$unit")" "ExecStart=/opt/airlock/libexec/airlock-firstboot"

pass "first boot"
