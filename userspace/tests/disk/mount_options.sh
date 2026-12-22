# Mount options that change what a mount does: `noload` leaves the journal
# alone, `grpid` gives a new file its directory's group, `minixdf` has `statfs`
# count the blocks of the filesystem's own tables.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
fail() { echo "$*"; exit 1; }
mkdir /options
truncate -s 16M /options.img
mkfs.ext4 -q -F -b 4096 /options.img
dd if=/fixtures/random of=/options.block bs=4096 count=1 status=none
debugfs -w -f - /options.img <<'DEBUGFS'
jo
jw -b 3000 /options.block
jc
DEBUGFS
cp /options.img /options.before
# Block 3000 is a free one, so what it holds tells whether the log was
# replayed.
replayed() { dd if=/options.img bs=4096 skip=3000 count=1 status=none | cmp -s - /options.block; }

# A loop device that can be written, unlike one that `-o loop,ro` makes.
disk=$(losetup --find --show /options.img)
for option in noload norecovery; do
    mount -t ext4 -o ro,$option "$disk" /options
    [ -d /options/lost+found ] || fail "$option: an empty root"
    case $(uname -r) in
        *epitaph*) ! mount -o remount,rw /options || fail "$option: writable with an old journal" ;;
    esac
    umount /options
    cmp /options.img /options.before || fail "$option changed the disk"
    ! mount -t ext4 -o $option "$disk" /options || fail "$option: writable"
done
! replayed || fail 'the journal was replayed'
mount -t ext4 -o ro "$disk" /options
umount /options
losetup -d "$disk"
replayed || fail 'the journal was not replayed'

group() { stat -c %g "/options/$1"; }
mount -t ext4 -o loop,grpid /options.img /options
mkdir /options/shared
chgrp 1234 /options/shared
touch /options/shared/file
mkdir /options/shared/dir
[ "$(group shared/file) $(group shared/dir)" = '1234 1234' ] || fail 'grpid: another group'
[ "$(stat -c %a /options/shared/dir)" = 755 ] || fail 'grpid: another mode'
mount -o remount,nogrpid /options
touch /options/shared/own
[ "$(group shared/own)" = 0 ] || fail 'nogrpid: the group of the directory'
umount /options

about() { dumpe2fs -h /options.img 2> /dev/null | sed -n "s/^$1: *//p"; }
all=$(about 'Block count')
data=$((all - $(about 'Overhead clusters')))
mount -t ext4 -o loop /options.img /options
[ "$(stat -f -c %b /options)" = $data ] || fail "$(stat -f -c %b /options) blocks for data, not $data"
mount -o remount,minixdf /options
[ "$(stat -f -c %b /options)" = "$all" ] || fail "minixdf: $(stat -f -c %b /options) blocks, not $all"
grep -q ' /options ext4 .*minixdf' /proc/mounts || fail 'minixdf is not among the options'
mount -o remount,bsddf /options
[ "$(stat -f -c %b /options)" = $data ] || fail 'bsddf changes nothing'
umount /options

# The superblock is read from where it always is, so another place fails.
case $(uname -r) in
    *epitaph*) ! mount -t ext4 -o loop,sb=131072 /options.img /options || fail 'sb= was ignored' ;;
esac
mount -t ext4 -o loop,sb=1 /options.img /options
umount /options
e2fsck -fn /options.img
rm /options.img /options.before /options.block
rmdir /options
