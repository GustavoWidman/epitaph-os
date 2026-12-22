# A mount that fails gives the disk back: here the filesystem's root is a
# regular file.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /failed
truncate -s 16M /failed.img
mkfs.ext4 -q -F /failed.img
debugfs -w -R 'set_inode_field <2> mode 0100644' /failed.img
disk=$(losetup --find --show /failed.img)
if mount -t ext4 "$disk" /failed; then
    echo 'a root that is no directory was mounted'
    exit 1
fi
/nix/profile/bin/python3 -c '
import os, sys
os.close(os.open(sys.argv[1], os.O_RDWR | os.O_EXCL))' "$disk"
mkfs.ext4 -q -F "$disk"
mount -t ext4 "$disk" /failed
umount /failed
losetup -d "$disk"
rm /failed.img
rmdir /failed
