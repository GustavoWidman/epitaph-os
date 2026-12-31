# cryptsetup's volumes: both versions, both lengths of keys and both sizes of
# sectors.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || /bin/mount -t sysfs none /sys
mkdir -p /run
fail() { echo "$*" >&2; exit 1; }
refused() { if "$@" > /tmp/refused 2>&1; then fail "$*: went well"; fi; }
printf secret > /tmp/key
printf wrong > /tmp/wrong
disk=/dev/mapper/vault
quick="--pbkdf pbkdf2 --pbkdf-force-iterations 1000"
format() {
    rm -f $image
    truncate -s 16M $image
    [ "$2" = luks1 ] || set -- "$@" --luks2-keyslots-size 1M
    cryptsetup -q luksFormat $quick --key-file /tmp/key "$@" $image
}
open() { cryptsetup open --key-file /tmp/key "$@" $image vault; }

# A test that takes too long is killed, and only another process can clean up
# after it.
tidy() {
    [ -b $disk ] || return 0
    dmsetup remove --force --retry vault
} > /dev/null 2>&1
(
    while kill -0 $$ 2> /dev/null; do sleep 0.2; done
    tidy
) &
watcher=$!
trap 'kill $watcher; tidy' EXIT

# More than one request of 1 MiB, and than the 256 KiB from which on a write
# is encrypted by several CPUs.
size=$((2 << 20))

for volume in "luks1 512 512" "luks1 256 512" "luks2 512 512" "luks2 256 4096" "luks2 512 4096"; do
    set -- $volume
    echo "$volume"
    image=/tmp/$1-$2-$3.img
    sector=
    [ "$1" = luks1 ] || sector="--sector-size $3"
    format --type "$1" --cipher aes-xts-plain64 --key-size "$2" $sector
    refused cryptsetup open --key-file /tmp/wrong $image vault
    open
    status=$(cryptsetup status vault)
    echo "$status" | grep -q "cipher: *aes-xts-plain64" || fail "$status"
    echo "$status" | grep -q "keysize: *$2" || fail "$status"
    [ "$(blockdev --getss $disk)" = "$3" ] || fail "sectors of $(blockdev --getss $disk)"
    dd if=/fixtures/random of=$disk bs=1M count=2 conv=fsync 2> /dev/null
    dd if=/fixtures/random of=$disk bs=4096 seek=1100 count=9 oflag=direct 2> /dev/null
    cryptsetup close vault
    open --readonly
    cmp -n $size /fixtures/random $disk
    dd if=$disk of=/tmp/direct bs=4096 skip=1100 count=9 iflag=direct 2> /dev/null
    cmp -n 36864 /tmp/direct /fixtures/random
    refused dd if=/dev/zero of=$disk bs=4096 count=1 conv=fsync
    cryptsetup close vault
done

# A read of the volume counts for the group of who reads, there and at the disk
# below.
image=/tmp/luks2-512-4096.img
groups=/sys/fs/cgroup
[ -e $groups/cgroup.procs ] || /bin/mount -t cgroup2 none $groups
echo +io > $groups/cgroup.subtree_control
mkdir $groups/vault
open
(
    echo 0 > $groups/vault/cgroup.procs
    dd if=$disk of=/dev/null bs=64k count=16 iflag=direct 2> /dev/null
)
below=$(cryptsetup status vault | sed -n 's/^ *device: *//p')
for device in $disk "$below"; do
    number=$(cat "/sys/block/$(basename "$(readlink -f "$device")")/dev")
    grep -q "^$number rbytes=1048576 " $groups/vault/io.stat ||
        fail "$device, $number: $(cat $groups/vault/io.stat)"
done
cryptsetup close vault
rmdir $groups/vault

# What went in is nowhere to read in any of them.
/nix/profile/bin/python3 - /tmp/luks[12]-*.img << 'PY'
import sys
plain = open("/fixtures/random", "rb").read(512)
assert len(sys.argv) == 6, sys.argv
for image in sys.argv[1:]:
    assert plain not in open(image, "rb").read(), f"the data is there to read in {image}"
PY
rm /tmp/luks[12]-*.img /tmp/key /tmp/wrong
[ "$(dmsetup ls)" = "No devices found" ] || fail "left: $(dmsetup ls)"
