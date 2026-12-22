# A synchronous write that must not wait may fail, but what it left in the
# page cache reaches the disk with the next fsync. The filesystem is mounted
# anew, so that its block bitmaps have to be read.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /nowait
truncate -s 1G /nowait.img
mkfs.ext4 -q -F -b 4096 /nowait.img
mount -t ext4 -o loop /nowait.img /nowait
for i in 0 1 2 3 4 5 6 7; do
    mkdir /nowait/$i
    truncate -s 1M /nowait/$i/file
done
umount /nowait
mount -t ext4 -o loop /nowait.img /nowait
/nix/profile/bin/python3 - <<'PY'
import os

seen = []
for i in range(8):
    path = f"/nowait/{i}/file"
    fd = os.open(path, os.O_RDWR)
    data = bytes([i + 1]) * 8192
    try:
        done = os.pwritev(fd, [data], 65536, os.RWF_NOWAIT | os.RWF_DSYNC)
        assert done == len(data), done
    except OSError as err:
        print(path, err)
    held = os.pread(fd, len(data), 65536)
    assert held in (data, bytes(len(data))), "neither the old data nor the new"
    os.fsync(fd)
    os.close(fd)
    seen.append(held)
with open("/proc/sys/vm/drop_caches", "w") as drop:
    drop.write("3")
for i, held in enumerate(seen):
    fd = os.open(f"/nowait/{i}/file", os.O_RDONLY)
    assert os.pread(fd, len(held), 65536) == held, f"file {i} lost what was read from it"
    os.close(fd)
PY
umount /nowait
e2fsck -fn /nowait.img
rm /nowait.img
rmdir /nowait
