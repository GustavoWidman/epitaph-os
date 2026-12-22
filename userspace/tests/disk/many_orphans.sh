# More unlinked files than the journal has blocks, each with an inode table
# block of its own, are all closed at once: the filesystem frees them and goes
# on.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /orphans
truncate -s 64M /orphans.img
# A journal of 1024 blocks, and one inode to a block.
mkfs.ext4 -q -F -b 4096 -I 4096 -N 2000 -J size=4 /orphans.img
mount -t ext4 -o loop /orphans.img /orphans
/nix/profile/bin/python3 - <<'PY'
import os
import resource

FILES = 1200
resource.setrlimit(resource.RLIMIT_NOFILE, (2 * FILES, 2 * FILES))
free = lambda: os.statvfs("/orphans").f_ffree
before = free()
held = []
for i in range(FILES):
    path = f"/orphans/{i}"
    held.append(os.open(path, os.O_RDWR | os.O_CREAT))
    os.write(held[-1], b"held")
    os.unlink(path)
os.sync()
assert free() == before - FILES, f"{before - free()} inodes in use"
for fd in held:
    os.close(fd)
os.sync()
fd = os.open("/orphans/after", os.O_RDWR | os.O_CREAT)
os.write(fd, b"still here")
os.fsync(fd)
os.close(fd)
assert free() == before - 1, f"{before - free()} inodes in use after it"
PY
umount /orphans
e2fsck -fn /orphans.img
rm /orphans.img
rmdir /orphans
