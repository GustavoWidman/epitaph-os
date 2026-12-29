# dmsetup makes, changes and removes disks of the targets there are.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
# Nobody else makes the nodes here.
export DM_DISABLE_UDEV=1
mountpoint -q /sys || /bin/mount -t sysfs none /sys
fail() { echo "$*" >&2; exit 1; }
same() { [ "$1" = "$2" ] || fail "$3: '$1', not '$2'"; }
refused() { if "$@" > /tmp/refused 2>&1; then fail "$*: went well"; fi; }

# $3 sectors of $1 from $2 on.
part() { dd if="$1" bs=512 skip="$2" count="$3" 2> /dev/null; }

grep -q "device-mapper" /proc/devices || fail "no major number"
grep -q "236 device-mapper" /proc/misc || fail "no control device"
dmsetup version | grep -q "Driver version: *4" || fail "$(dmsetup version)"
for kind in linear crypt error flakey log-writes zero; do
    dmsetup targets | grep -q "^$kind " || fail "no $kind target"
done

truncate -s 16M /tmp/one /tmp/two
one=$(losetup -f --show /tmp/one)
two=$(losetup -f --show /tmp/two)
# A name in /dev/mapper may be a link.
numbers() { echo "$((0x$(stat -L -c %t "$1"))):$((0x$(stat -L -c %T "$1")))"; }

# Two pieces of devices with zeroes in between.
dmsetup create joined -u TEST-joined << END
0 100 linear $one 50
100 28 zero
128 1000 linear $two 8
END
disk=/dev/mapper/joined
[ -b "$disk" ] || fail "no $disk"
same "$(blockdev --getsz $disk)" 1128 "its size"
same "$(dmsetup table joined)" "0 100 linear $(numbers "$one") 50
100 28 zero 
128 1000 linear $(numbers "$two") 8" "its table"
same "$(dmsetup info -c --noheadings -o name,uuid,open,segments,events joined)" \
    "joined:TEST-joined:0:3:0" "what is said of it"
dd if=/fixtures/random of=$disk bs=512 count=1128 conv=fsync 2> /dev/null
part /fixtures/random 0 100 > /tmp/want
part /tmp/one 50 100 | cmp - /tmp/want || fail "the first piece differs"
part /fixtures/random 128 1000 > /tmp/want
part /tmp/two 8 1000 | cmp - /tmp/want || fail "the last piece differs"
part /dev/zero 0 28 > /tmp/want
part $disk 100 28 | cmp - /tmp/want || fail "the zeroes kept what was written"

# What sysfs has of it.
name=$(basename "$(readlink -f /sys/dev/block/"$(numbers $disk)")")
same "$(cat /sys/block/"$name"/dm/name)" joined "the name in sysfs"
same "$(cat /sys/block/"$name"/dm/uuid)" TEST-joined "the UUID in sysfs"
same "$(cat /sys/block/"$name"/dm/suspended)" 0 "the state in sysfs"
[ -d /sys/block/"$name"/slaves/"$(basename "$one")" ] || fail "no slave"
[ -d /sys/block/"$(basename "$one")"/holders/"$name" ] || fail "no holder"

# A device that a table has is not for others, and a disk that is open stays.
refused mount -t ext4 "$one" /mnt
exec 7< $disk
refused dmsetup remove joined
exec 7<&-

# Another table takes the place of the first one, larger or smaller.
dmsetup suspend joined
same "$(cat /sys/block/"$name"/dm/suspended)" 1 "the state once suspended"
dmsetup load joined --table "0 2000 linear $two 0"
dmsetup info joined | grep -q "Tables present: *LIVE & INACTIVE" || fail "no second table"
dmsetup resume joined
same "$(blockdev --getsz $disk)" 2000 "the new size"
[ ! -d /sys/block/"$name"/slaves/"$(basename "$one")" ] || fail "the old slave is there"
dmsetup deps -o devname joined | grep -q "$(basename "$two")" || fail "$(dmsetup deps joined)"
dmsetup load joined --table "0 8 error"
dmsetup clear joined
dmsetup info joined | grep -q "Tables present: *LIVE$" || fail "the second table stays"

# A program that waits hears of a new name, also of one that came before it.
dmsetup wait --uuid TEST-joined 0 > /tmp/waited &
waiter=$!
sleep 0.1
dmsetup rename joined renamed
wait $waiter
[ -b /dev/mapper/renamed ] && [ ! -e $disk ] || fail "the old name stays"
same "$(cat /sys/block/"$name"/dm/name)" renamed "the new name in sysfs"
disk=/dev/mapper/renamed

# Its last user takes a disk along that is to go.
exec 7< $disk
dmsetup remove --deferred renamed
[ -d /sys/block/"$name" ] || fail "an open disk went"
exec 7<&-
for _ in $(seq 100); do
    [ -d /sys/block/"$name" ] || break
    sleep 0.05
done
[ ! -d /sys/block/"$name" ] || fail "the disk stays after its last user"
dmsetup mknodes

# A mapped disk has no partitions, whatever a table on it says.
printf 'label: gpt\nstart=2048,size=8192\n' | sfdisk -q /tmp/two
dmsetup create whole --table "0 $((16 * 2048)) linear $two 0"
refused blockdev --rereadpt /dev/mapper/whole
grep -q "Invalid argument" /tmp/refused || fail "$(cat /tmp/refused)"
refused addpart /dev/mapper/whole 1 2048 8192
grep -q "Invalid argument" /tmp/refused || fail "$(cat /tmp/refused)"
name=$(basename "$(readlink -f /sys/dev/block/"$(numbers /dev/mapper/whole)")")
[ -z "$(find /sys/block/"$name"/ -name partition)" ] || fail "a mapped disk has partitions"
dmsetup remove whole

# Tables that are wrong leave nothing behind.
refused dmsetup create bad --table "0 100000 linear $one 0"
refused dmsetup create bad --table "8 8 zero"
refused dmsetup create bad --table "0 8 nonsense"
refused dmsetup create bad --table "0 8 linear /dev/nothing 0"
refused dmsetup create bad/name --table "0 8 zero"
dmsetup create broken --table "0 8 error"
refused dd if=/dev/mapper/broken of=/dev/null bs=4096 count=1
refused dmsetup create broken --table "0 8 zero"
dmsetup remove broken
same "$(dmsetup ls)" "No devices found" "what is left"

# Keys are nothing for a program without the rights.
/nix/profile/bin/python3 - << 'PY'
import errno, fcntl, os
control = os.open("/dev/mapper/control", os.O_RDWR)
os.setresuid(65534, 65534, 65534)
try:
    fcntl.ioctl(control, 0xc138fd00, bytearray(312))
except OSError as err:
    assert err.errno == errno.EACCES, err
else:
    raise AssertionError("an ioctl went well without rights")
PY

# Epitaph limits how many disks are on top of each other, loop devices too.
if grep -q "(epitaph)" /proc/version; then
    on=$one
    count=0
    while [ $count -lt 20 ] && dmsetup create "level$count" --table "0 64 linear $on 0" 2> /tmp/refused; do
        on=/dev/mapper/level$count
        count=$((count + 1))
    done
    [ $count -ge 3 ] && [ $count -lt 20 ] || fail "$count disks on a loop device"
    grep -q "Too many links" /tmp/refused || fail "$(cat /tmp/refused)"
    refused losetup -f "$on"
    refused dmsetup load level0 --table "0 64 linear /dev/mapper/level1 0"
    dmsetup create aside --table "0 64 linear $two 0"
    refused dmsetup load level0 --table "0 64 linear /dev/mapper/aside 0"
    dmsetup remove aside
    while [ $count -gt 0 ]; do
        count=$((count - 1))
        dmsetup remove "level$count"
    done
fi

# What is written through a disk shows in the device below.
part /fixtures/random 0 8 > /tmp/new
part "$two" 4000 8 > /tmp/want
dmsetup create over --table "0 64 linear $two 4000"
dd if=/tmp/new of=/dev/mapper/over conv=fsync 2> /dev/null
dmsetup remove over
part "$two" 4000 8 | cmp - /tmp/new || fail "the device below has what it had before"

# One loses what is written, or fails, for some seconds out of so many.
part /dev/zero 0 8 > /tmp/want
dmsetup create flakey --table "0 64 zero"
disk=/dev/mapper/flakey
goes_wrong() {
    dmsetup suspend flakey
    dmsetup load flakey --table "0 64 flakey $two 4000 $*"
    dmsetup resume flakey
}
put() { dd if=/tmp/want of=$disk conv=fsync; }
goes_wrong 0 180 1 drop_writes
same "$(dmsetup table flakey)" \
    "0 64 flakey $(numbers "$two") 4000 0 180 1 drop_writes" "a flakey table"
put 2> /dev/null
part $disk 0 8 | cmp - /tmp/new || fail "a write that was to get lost did not"
goes_wrong 0 180 1 error_writes
refused put
part $disk 0 8 | cmp - /tmp/new || fail "a write that failed was made"
goes_wrong 0 180
same "$(dmsetup table flakey)" \
    "0 64 flakey $(numbers "$two") 4000 0 180 2 error_reads error_writes" "one that fails"
refused put
refused dd if=$disk of=/dev/null bs=4096 count=1
goes_wrong 180 0 1 error_reads
put 2> /dev/null
part $disk 0 8 | cmp - /tmp/want || fail "a write while all is well got lost"
dmsetup remove flakey
part "$two" 4000 8 | cmp - /tmp/want || fail "the device below lacks a write"
refused dmsetup create flakey --table "0 64 flakey $two 4000 0 0"
refused dmsetup create flakey --table "0 64 flakey $two 4000 0 1 2 drop_writes error_writes"

# One logs what is written to it on another device, for a program to replay.
dmsetup create logged --table "0 64 log-writes $two $one"
disk=/dev/mapper/logged
same "$(dmsetup table logged)" \
    "0 64 log-writes $(numbers "$two") $(numbers "$one")" "a table with a log"
same "$(dmsetup status logged)" "0 64 log-writes 0 0" "a log without entries"
dd if=/tmp/new of=$disk bs=4096 oflag=direct 2> /dev/null
dmsetup message logged 0 mark before
dd if=/tmp/want of=$disk bs=4096 seek=1 oflag=direct conv=fsync 2> /dev/null
dmsetup message logged 0 mark after
blkdiscard -o 8192 -l 8192 $disk
refused dmsetup message logged 0 mark
refused dmsetup message logged 0 mark two words
refused dmsetup message logged 0 note after
refused dmsetup create other --table "0 64 log-writes $two"
part $disk 0 8 | cmp - /tmp/new || fail "a disk with a log lost a write"
dmsetup remove logged
/nix/profile/bin/python3 - "$one" << 'PY'
import struct, sys
log = open(sys.argv[1], "rb")
magic, version, count, block = struct.unpack("<QQQI", log.read(28))
assert (magic, version, block) == (0x6a736677736872, 1, 512), (magic, version, block)
new, want = (open("/tmp/" + name, "rb").read() for name in ("new", "want"))
found, at = [], block
for _ in range(count):
    log.seek(at)
    first = log.read(block)
    sector, sectors, flags, mark = struct.unpack("<QQQQ", first[:32])
    data = b"" if flags & 4 else log.read(sectors * block)
    at += block + len(data)
    found.append((flags & ~16, sector, sectors, data or first[32:32 + mark]))
flushes = [entry for entry in found if entry[0] == 1]
assert flushes, "no flush was logged"
found = [entry for entry in found if entry[0] != 1]
assert found == [
    (8, 0, 0, b"before"),
    (0, 0, 8, new),
    (0, 8, 8, want),
    (8, 0, 0, b"after"),
    (4, 16, 16, b""),
    (8, 0, 0, b"dm-log-writes-end"),
], [entry[:3] for entry in found]
PY

# A device keeps what it read while a program or a mount has it open, and
# reads again after that. The filesystem does not use its last block.
mkdir -p /mnt
last=$((16 * 2048 - 8))
behind() { dd if="$1" of=/tmp/one bs=512 seek=$last conv=notrunc 2> /dev/null; }
mkfs.ext4 -q -F -b 4096 "$one"
part /dev/zero 0 8 > /tmp/want
for hold in program mount; do
    behind /tmp/want
    case $hold in
    program) exec 7< "$one" ;;
    mount) mount -r -t ext4 "$one" /mnt ;;
    esac
    part "$one" $last 8 | cmp - /tmp/want || fail "$hold: not what the file has"
    behind /tmp/new
    part "$one" $last 8 | cmp - /tmp/want || fail "$hold: an open device read again"
    case $hold in
    program) exec 7<&- ;;
    mount) umount /mnt ;;
    esac
    part "$one" $last 8 | cmp - /tmp/new || fail "$hold: a closed device kept its pages"
done

# So does a partition, whatever else of the disk is open.
printf 'label: gpt\nstart=2048,size=8192\n' | sfdisk -q /tmp/two
parts=$(losetup -fP --show /tmp/two)
exec 7< "$parts"
part "${parts}p1" 0 8 > /tmp/want
dd if=/tmp/new of=/tmp/two bs=512 seek=2048 conv=notrunc 2> /dev/null
part "${parts}p1" 0 8 | cmp - /tmp/new || fail "a closed partition kept its pages"
exec 7<&-
losetup -d "$parts"

losetup -d "$one" "$two"
rm /tmp/one /tmp/two /tmp/want /tmp/new
