# A journal with a committed transaction whose copy of a block has a wrong
# checksum: the mount fails, says where, and leaves the log for e2fsck.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /journal
truncate -s 16M /journal.img
mkfs.ext4 -q -F -b 4096 -O metadata_csum /journal.img
dd if=/fixtures/random of=/journal.block bs=4096 count=1 status=none
debugfs -w -f - /journal.img <<'DEBUGFS'
jo -c
jw -b 3000 /journal.block
jc
DEBUGFS
# The log starts with a descriptor in block 1, and the copy follows.
copy=$(debugfs -R 'bmap <8> 2' /journal.img)
printf damage | dd of=/journal.img bs=1 seek=$((copy * 4096 + 100)) conv=notrunc status=none
cp /journal.img /journal.before
if mount -t ext4 -o loop /journal.img /journal; then
    echo 'a damaged journal was replayed'
    exit 1
fi
dmesg | grep -E 'in journal block 2$|block 2 of the journal has a wrong checksum'
# Linux writes the blocks that are good before it fails.
case $(uname -r) in
    *epitaph*) cmp /journal.img /journal.before ;;
esac
e2fsck -fy /journal.img || [ $? -eq 1 ]
mount -t ext4 -o loop /journal.img /journal
umount /journal
rm /journal.img /journal.before /journal.block
rmdir /journal
