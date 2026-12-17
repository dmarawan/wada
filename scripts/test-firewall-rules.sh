#!/usr/bin/env bash
# Only on a fresh CI runner. All device names originate here.
set -euo pipefail
[[ $EUID == 0 && ${WADA_RULE_TESTS:-} == 1 ]]
umask 077
cd "$(dirname "$0")/.."
root=/var/lib/wada/private
rules=/run/udev/rules.d
mkdir -p "$rules"
# Refuse any existing installation. Never remove another run's policy.
mkdir /var/lib/wada
mkdir "$root"
dir=$(mktemp -d /var/lib/wada/test-XXXXXXXXXX)
id=${dir##*/}
name=wada-$id
uuid=WADA-$id
guest_rule=$rules/08-wada-$id.rules
installed=()
source_loop= private_loop= mapped=
owned() {
  [[ $1 =~ ^/dev/loop[0-9]+$ && $(cat "/sys/block/${1##*/}/loop/backing_file") == "$2" ]]
}
detach() {
  owned "$1" "$2" || return 1
  losetup --detach "$1" || return 1
  for _ in {1..50}; do
    [[ -e /sys/block/${1##*/}/loop/backing_file ]] || return 0
    sleep 0.1
  done
  return 1
}
cleanup() {
  local rc=$?
  if [[ $mapped ]]; then
    [[ $(dmsetup info -c --noheadings -o uuid "$name") == "$uuid" ]] || exit 1
    dmsetup remove --retry "$name"
    [[ ! -e /dev/mapper/$name && ! -e /sys/block/dm-$minor/dm/uuid ]]
  fi
  if [[ $private_loop ]]; then detach "$private_loop" "$root/$id" || rc=1; fi
  if [[ $source_loop ]]; then detach "$source_loop" "$dir/source" || rc=1; fi
  for file in "${installed[@]}"; do rm -f -- "$file"; done
  udevadm control --reload
  rm -f -- "$dir/source" "$root/$id"
  rmdir "$dir" "$root" /var/lib/wada
  exit "$rc"
}
trap cleanup EXIT

for file in packaging/udev/*.rules; do
  target=$rules/${file##*/}
  [[ ! -e $target && ! -L $target ]]
  install -m 0644 "$file" "$target"
  installed+=("$target")
done
# A loop has no WWID. Select the exact source backing path and slot in
# place of the hardware selector. All subsequent rules are the shipped ones.
echo "SUBSYSTEM==\"block\", ATTR{partition}==\"1\", ATTRS{loop/backing_file}==\"$dir/source\", ENV{WADA_GUEST}=\"$id\"" > "$guest_rule"
installed+=("$guest_rule")
udevadm control --reload
truncate -s 40M "$dir/source"
sgdisk -o -n 1:2048:+32M -t 1:0700 "$dir/source"
mkfs.vfat --offset=2048 "$dir/source" 32768
truncate -s 32M "$root/$id"
mkfs.vfat "$root/$id"
source_loop=$(losetup --find --show --partscan "$dir/source")
owned "$source_loop" "$dir/source"
private_loop=$(losetup --find --show "$root/$id")
owned "$private_loop" "$root/$id"
guest=${source_loop}p1
[[ -e /sys/block/${source_loop##*/}/${guest##*/}/partition ]]
dmsetup create "$name" --uuid "$uuid" --table "0 65536 linear $private_loop 0"
mapped=yes
[[ $(dmsetup info -c --noheadings -o uuid "$name") == "$uuid" ]]
minor=$(dmsetup info -c --noheadings -o minor "$name" | tr -d ' ')
[[ $minor =~ ^[0-9]+$ && $(cat "/sys/block/dm-$minor/dm/uuid") == "$uuid" ]]
map=/dev/dm-$minor
udevadm settle
systemctl is-active udisks2
# The daemon sees the source loop itself, which no Wada rule selects.
for _ in {1..30}; do
  udisksctl info -b "$source_loop" > /dev/null 2>&1 && break
  sleep 0.2
done
udisksctl info -b "$source_loop" | grep -Eq 'HintIgnore: +false'
for node in "$guest" "$private_loop" "$map"; do
  for pass in add change; do
    if [[ $pass == change ]]; then udevadm trigger --action=change --settle "$node"; fi
    props=$(udevadm info --query=property "$node")
    echo "$node $pass"
    echo "$props"
    for required in UDISKS_IGNORE=1 UDISKS_AUTO=0 SYSTEMD_READY=0 DM_UDEV_DISABLE_OTHER_RULES_FLAG=1 UDEV_DISABLE_PERSISTENT_STORAGE_RULES_FLAG=1; do
      grep -qx "$required" <<< "$props"
    done
    if [[ $node == "$guest" ]]; then
      grep -qx "WADA_GUEST=$id" <<< "$props"
    else
      grep -qx 'WADA_SYNTHETIC=1' <<< "$props"
      [[ $(stat -Lc %u:%g:%a "$node") == 0:0:600 ]]
    fi
    # Ask the daemon itself, not just the udev database. udisks can mount a
    # device only through its Filesystem interface. Ubuntu 26.04's udisks
    # does not process devices our rules mark at all: it keeps no object
    # (the guest partition) or only the stale object of a loop that existed
    # before setup, without a Filesystem interface (the private loop). An
    # object that is processed must say HintIgnore true. The parent loop
    # and the restore step below prove that udisks does probe the same
    # partition once our selector is gone.
    for _ in {1..30}; do
      info=$(udisksctl info -b "$node" 2>&1) && grep -Eq 'HintIgnore: +true' <<< "$info" && break
      sleep 0.2
    done
    echo "$info"
    if [[ $info != "Error looking up object for device $node" ]]; then
      grep -Eq 'HintIgnore: +true' <<< "$info" ||
        ! grep -q 'org.freedesktop.UDisks2.Filesystem:' <<< "$info" || exit 1
      ! grep -Eq 'MountPoints: +/' <<< "$info" || exit 1
    fi
    dev=$(stat -Lc '%Hr:%Lr' "$node")
    awk -v d="$dev" '$3 == d { exit 1 }' /proc/self/mountinfo
  done
done
# Prove removal of our guest selector restores ordinary discovery.
rm "$guest_rule"
udevadm control --reload
udevadm trigger --action=change --settle "$guest"
props=$(udevadm info --query=property "$guest")
echo "$props"
if grep -Eq '^(WADA_GUEST=|UDISKS_IGNORE=1|SYSTEMD_READY=0)' <<< "$props"; then exit 1; fi
grep -qx 'ID_FS_TYPE=vfat' <<< "$props"
# udisks offers the same partition again once the selector is gone.
for _ in {1..30}; do
  info=$(udisksctl info -b "$guest" 2>&1) && break
  sleep 0.2
done
echo "$info"
grep -Eq 'HintIgnore: +false' <<< "$info"
grep -Eq 'IdType: +vfat' <<< "$info"
