# cryptsetup's volumes: both versions, both lengths of keys, both sizes of
# sectors, damaged headers, and what a suspended one keeps.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || /bin/mount -t sysfs none /sys
mkdir -p /run
fail() { echo "$*" >&2; exit 1; }
refused() { if "$@" > /tmp/refused 2>&1; then fail "$*: went well"; fi; }
image=/tmp/luks.img
printf secret > /tmp/key
printf wrong > /tmp/wrong
disk=/dev/mapper/vault
quick="--pbkdf pbkdf2 --pbkdf-force-iterations 1000"
format() {
    rm -f $image
    truncate -s 48M $image
    cryptsetup -q luksFormat $quick --key-file /tmp/key "$@" $image
}
open() { cryptsetup open --key-file /tmp/key "$@" $image vault; }

for volume in "luks1 512 512" "luks1 256 512" "luks2 512 512" "luks2 256 4096" "luks2 512 4096"; do
    set -- $volume
    echo "$volume"
    sector=
    [ "$1" = luks1 ] || sector="--sector-size $3"
    format --type "$1" --cipher aes-xts-plain64 --key-size "$2" $sector
    refused cryptsetup open --key-file /tmp/wrong $image vault
    open
    cryptsetup status vault | grep -q "cipher: *aes-xts-plain64" || fail "$(cryptsetup status vault)"
    cryptsetup status vault | grep -q "keysize: *$2" || fail "$(cryptsetup status vault)"
    [ "$(blockdev --getss $disk)" = "$3" ] || fail "sectors of $(blockdev --getss $disk)"
    dd if=/fixtures/random of=$disk bs=1M count=20 conv=fsync 2> /dev/null
    dd if=/fixtures/random of=$disk bs=4096 seek=6000 count=9 oflag=direct 2> /dev/null
    cryptsetup close vault
    # An encrypted sector is not the one that went in.
    /nix/profile/bin/python3 - $image << 'PY'
import sys
plain = open("/fixtures/random", "rb").read(4096)
assert plain[:512] not in open(sys.argv[1], "rb").read(), "the data is there to read"
PY
    open --readonly
    cmp -n $((20 << 20)) /fixtures/random $disk
    dd if=$disk of=/tmp/direct bs=4096 skip=6000 count=9 iflag=direct 2> /dev/null
    cmp -n 36864 /tmp/direct /fixtures/random
    refused dd if=/dev/zero of=$disk bs=4096 count=1 conv=fsync
    cryptsetup close vault
done

# A filesystem that discards what it frees, on a volume that lets it.
open --allow-discards
mkfs.ext4 -q $disk
mkdir -p /vault
mount -t ext4 $disk /vault
refused cryptsetup close vault
cp /fixtures/random /tmp/random
dd if=/tmp/random of=/vault/file bs=1M count=8 conv=fsync 2> /dev/null
umount /vault
cryptsetup close vault
open
e2fsck -fn $disk > /dev/null
mount -t ext4 $disk /vault
cmp -n $((8 << 20)) /tmp/random /vault/file

# A suspended volume has no key, and what is asked of it waits for one.
echo later > /vault/later
sync
cryptsetup luksSuspend vault
dmsetup table --showkeys vault | grep -q " 0\{128\} " || fail "the key is there: $(dmsetup table vault)"
echo 3 > /proc/sys/vm/drop_caches
cat /vault/later > /tmp/later &
reader=$!
sleep 0.3
kill -0 $reader || fail "a suspended volume was read"
refused cryptsetup luksResume --key-file /tmp/wrong vault
cryptsetup luksResume --key-file /tmp/key vault
wait $reader
[ "$(cat /tmp/later)" = later ] || fail "read: $(cat /tmp/later)"
umount /vault

# Smaller and as large as it can be.
cryptsetup resize --key-file /tmp/key --size 2048 vault
[ "$(blockdev --getsz $disk)" = 2048 ] || fail "$(blockdev --getsz $disk) sectors after one resize"
cryptsetup resize --key-file /tmp/key vault
[ "$(blockdev --getsz $disk)" -gt 2048 ] || fail "$(blockdev --getsz $disk) sectors after the other"
cryptsetup close vault

# The key is in the table itself if it is not to be in a keyring.
open --disable-keyring
dmsetup table vault | grep -q " 0\{128\} " || fail "$(dmsetup table vault)"
if dmsetup table --showkeys vault | grep -q " 0\{128\} "; then fail "no key is shown to root"; fi
cryptsetup close vault

# A damaged first header leaves the second one, and both leave nothing.
dd if=/dev/urandom of=$image bs=1024 seek=1 count=3 conv=notrunc 2> /dev/null
open
e2fsck -fn $disk > /dev/null
cryptsetup close vault
dd if=/dev/urandom of=$image bs=1M count=1 conv=notrunc 2> /dev/null
refused open
[ ! -e $disk ] || fail "a volume without a header"
format --type luks1
dd if=/dev/urandom of=$image bs=4096 seek=1 count=60 conv=notrunc 2> /dev/null
refused open
truncate -s 100K $image
refused open
rm $image /tmp/random /tmp/key /tmp/wrong
[ "$(dmsetup ls)" = "No devices found" ] || fail "left: $(dmsetup ls)"
