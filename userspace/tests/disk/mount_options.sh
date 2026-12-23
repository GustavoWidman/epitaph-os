# Mount options that change what a mount does: `noload` leaves the journal
# alone, `grpid` gives a new file its directory's group, `minixdf` has `statfs`
# count the blocks of the filesystem's own tables. `data=` stays what the
# mount made it, and the superblock's own options hold where a mount says
# nothing.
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

# What `/proc/mounts` says is the mode that is in force: Epitaph has one.
shown() { sed -n 's/.* \/options ext4 .*data=\([a-z]*\).*/\1/p' /proc/mounts; }
has_mode() {
    case $(uname -r) in *epitaph*) set -- ordered ;; esac
    [ "$(shown)" = "$1" ] || fail "data=$(shown), not $1"
}
has_mode_of_superblock() {
    case $(uname -r) in *epitaph*) has_mode ordered ;; esac
}
mount -t ext4 -o loop,data=journal /options.img /options
has_mode journal
mount -o remount,data=journal /options
mount -o remount,ro /options
mount -o remount,rw /options
has_mode journal
! mount -o remount,data=writeback /options || fail 'a remount changed the data mode'
umount /options
mount -t ext4 -o loop,data=writeback /options.img /options
has_mode writeback
umount /options
mount -t ext4 -o loop /options.img /options
! mount -o remount,data=journal /options || fail 'a remount brought the journal for data'
umount /options

tune2fs -o journal_data,bsdgroups /options.img > /dev/null
mount -t ext4 -o loop /options.img /options
has_mode_of_superblock
touch /options/shared/default
[ "$(group shared/default)" = 1234 ] || fail 'bsdgroups in the superblock changes nothing'
umount /options
tune2fs -o ^journal_data,^bsdgroups /options.img > /dev/null
# `tune2fs` takes no comma in them.
debugfs -w -R 'set_super_value mount_opts data=journal,grpid,minixdf' /options.img 2> /dev/null
mount -t ext4 -o loop,nogrpid /options.img /options
has_mode_of_superblock
touch /options/shared/over
[ "$(group shared/over)" = 0 ] || fail 'the superblock goes before the mount'
grep -q ' /options ext4 .*minixdf' /proc/mounts || case $(uname -r) in
    *epitaph*) fail 'minixdf in the superblock changes nothing' ;;
esac
umount /options
tune2fs -E mount_opts=no_such_option /options.img > /dev/null
mount -t ext4 -o loop /options.img /options
umount /options
tune2fs -E mount_opts= /options.img > /dev/null
case $(uname -r) in
    *epitaph*) dmesg | grep -q 'data=journal is not supported' || fail 'the log says nothing of data=journal' ;;
esac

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
