# Zeroing a range fails on a disk without room for its holes, and what was
# written there and has not reached the disk stays.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /full
truncate -s 32M /full.img
mkfs.ext4 -q -F -b 4096 -m 0 /full.img
mount -t ext4 -o loop /full.img /full
/nix/profile/bin/python3 - <<'PY'
import os
import subprocess

BLOCK = 4096
view = os.statvfs("/full")
filler = os.open("/full/filler", os.O_RDWR | os.O_CREAT)
os.posix_fallocate(filler, 0, (view.f_bavail - 512) * BLOCK)
os.fsync(filler)

data = bytes(range(256)) * 16 * 4
fd = os.open("/full/sparse", os.O_RDWR | os.O_CREAT)
size = 16 << 20
os.truncate(fd, 2 * size)
os.pwrite(fd, data, 8 * BLOCK)
zero = ["fallocate", "--zero-range", "--offset", "100", "--length", str(size), "/full/sparse"]
done = subprocess.run(zero, stderr=subprocess.PIPE)
assert b"No space left" in done.stderr, done
assert os.pread(fd, len(data), 8 * BLOCK) == data, "the failed call lost data"
os.fsync(fd)
os.close(filler)
os.unlink("/full/filler")
os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
assert os.pread(fd, len(data), 8 * BLOCK) == data, "the data did not reach the disk"
subprocess.run(zero, check=True)
assert os.pread(fd, size + 100, 0) == bytes(size + 100), "the range is not zero"
PY
umount /full
e2fsck -fn /full.img
rm /full.img
rmdir /full
