# A filesystem made without extents that tune2fs turned into ext4: its files
# and directories, mapped by indirect blocks, take writes, truncates, holes
# and new names, and have them after another mount.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir -p /old /old-tree/dir
dd if=/fixtures/random of=/old-tree/written bs=4096 count=100 status=none
cp /old-tree/written /old-tree/cut
cp /old-tree/written /old-tree/punched
cp /old-tree/written /old-tree/mapped
truncate -s 64M /old.img
mkfs.ext4 -q -F -b 4096 -O ^extent,^64bit -d /old-tree /old.img
tune2fs -O extents /old.img > /dev/null
mount -t ext4 -o loop /old.img /old
/nix/profile/bin/python3 - <<'PY'
import mmap
import os

with open("/old/written", "r+b") as f:
    f.seek(50 * 4096 + 7)
    f.write(b"over")
    f.seek(150 * 4096)
    f.write(b"past the end")
os.truncate("/old/cut", 70 * 4096 + 5)
fd = os.open("/old/mapped", os.O_RDWR)
os.ftruncate(fd, 120 * 4096)
with mmap.mmap(fd, 120 * 4096) as memory:
    memory[60 * 4096] = 1
    memory[110 * 4096] = 2
os.close(fd)
for i in range(300):
    open(f"/old/dir/{i:0>200}", "w").close()
PY
fallocate -p -o $((20 * 4096)) -l $((60 * 4096)) /old/punched
umount /old
e2fsck -fn /old.img
mount -r -t ext4 -o loop /old.img /old
/nix/profile/bin/python3 - <<'PY'
import os

BLOCK = 4096
with open("/fixtures/random", "rb") as f:
    data = f.read(100 * BLOCK)


def expect(name, contents):
    with open(f"/old/{name}", "rb") as f:
        assert f.read() == bytes(contents), name


written = bytearray(data) + bytes(50 * BLOCK) + b"past the end"
written[50 * BLOCK + 7 : 50 * BLOCK + 11] = b"over"
expect("written", written)
expect("cut", data[: 70 * BLOCK + 5])
expect("punched", data[: 20 * BLOCK] + bytes(60 * BLOCK) + data[80 * BLOCK :])
mapped = bytearray(data) + bytes(20 * BLOCK)
mapped[60 * BLOCK] = 1
mapped[110 * BLOCK] = 2
expect("mapped", mapped)
assert len(os.listdir("/old/dir")) == 300
PY
umount /old
rm -r /old.img /old-tree
rmdir /old
