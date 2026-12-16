# A page spans several filesystem blocks.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /small
truncate -s 32M /small.img
mkfs.ext4 -q -F -b 1024 /small.img
mount -t ext4 -o loop /small.img /small
dd if=/fixtures/random of=/small/file bs=1024 count=97 conv=fsync
[ "$(stat -c %o /small/file)" = 1024 ]
dd if=/fixtures/random of=/small/partial bs=1024 count=8 conv=fsync
fallocate -p -o 1024 -l 2048 /small/partial
dd if=/fixtures/random of=/small/direct bs=4096 count=3 oflag=direct
dd if=/fixtures/random of=/small/sparse bs=1024 seek=5 count=1 conv=fsync
umount /small
e2fsck -fn /small.img
mount -r -t ext4 -o loop /small.img /small
cmp -n 99328 /fixtures/random /small/file
cmp -n 12288 /fixtures/random /small/direct
/nix/profile/bin/python3 - <<'PY'
from pathlib import Path
with open("/fixtures/random", "rb") as f:
    data = f.read(8192)
assert Path("/small/partial").read_bytes() == data[:1024] + bytes(2048) + data[3072:]
assert Path("/small/sparse").read_bytes() == bytes(5120) + data[:1024]
PY
umount /small
rm /small.img
rmdir /small
