# A loop device on a file of a FAT filesystem, which cannot have holes, still
# zeroes ranges and takes a filesystem.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /fat /inner
/nix/profile/bin/python3 - <<'PY'
import struct

SECTOR = 512
TOTAL = 40 * 2048
RESERVED, FATS, FAT_SECTORS = 32, 2, 640
boot = bytearray(SECTOR)
boot[0:11] = b"\xeb\x58\x90EPITAPH "
struct.pack_into("<HBHBHHBHHHII", boot, 11,
                 SECTOR, 1, RESERVED, FATS, 0, 0, 0xF8, 0, 63, 255, 0, TOTAL)
struct.pack_into("<IHHIHH", boot, 36, FAT_SECTORS, 0, 0, 2, 1, 6)
boot[64], boot[66] = 0x80, 0x29
boot[67:90] = b"\x34\x12\x34\x12LOOPONFAT  FAT32   "
boot[510:512] = b"\x55\xaa"
info = bytearray(SECTOR)
info[0:4], info[484:488] = b"RRaA", b"rrAa"
struct.pack_into("<II", info, 488, 0xFFFFFFFF, 0xFFFFFFFF)
info[510:512] = b"\x55\xaa"
with open("/fat.img", "wb") as image:
    image.truncate(TOTAL * SECTOR)
    for at in (0, 6):
        image.seek(at * SECTOR)
        image.write(boot + info)
    for fat in range(FATS):
        image.seek((RESERVED + fat * FAT_SECTORS) * SECTOR)
        image.write(struct.pack("<III", 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF))
PY
mount -t vfat -o loop /fat.img /fat
/nix/profile/bin/python3 -c 'open("/fat/disk", "wb").write(b"\xff" * (16 << 20))'
disk=$(losetup --find --show /fat/disk)
/nix/profile/bin/python3 - "$disk" <<'PY'
import errno
import os
import struct
import sys
from fcntl import ioctl

BLKDISCARD, BLKZEROOUT = 0x1277, 0x127F
fd = os.open(sys.argv[1], os.O_RDWR)
start, length = 1 << 20, 3 << 20
ioctl(fd, BLKZEROOUT, struct.pack("QQ", start, length))
os.fsync(fd)
got = os.pread(fd, length + 8192, start - 4096)
assert got == b"\xff" * 4096 + bytes(length) + b"\xff" * 4096, "another range was zeroed"
try:
    ioctl(fd, BLKDISCARD, struct.pack("QQ", 8 << 20, 1 << 20))
except OSError as err:
    assert err.errno == errno.EOPNOTSUPP, err
PY
# One request for more than the filesystem below reads at a time.
wrong=$(dd if="$disk" bs=1M count=1 skip=9 iflag=direct status=none | tr -d '\377' | wc -c)
[ "$wrong" = 0 ]
mkfs.ext4 -q -F "$disk"
mount -t ext4 "$disk" /inner
dd if=/fixtures/random of=/inner/file bs=65536 count=16 conv=fsync status=none
umount /inner
e2fsck -fn "$disk"
losetup -d "$disk"
umount /fat
rm /fat.img
rmdir /fat /inner
