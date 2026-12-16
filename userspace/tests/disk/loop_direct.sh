# O_DIRECT on a disk and on the file under it are independent.
set -eu
mountpoint -q /sys || mount -t sysfs none /sys
exec /nix/profile/bin/python3 - <<'PY'
import errno, mmap, os
from fcntl import ioctl
from pathlib import Path

SET_FD, CLR_FD, DIRECT_IO, BLOCK_SIZE = 0x4c00, 0x4c01, 0x4c08, 0x4c09
FREE = 0x4c82
ctl = os.open("/dev/loop-control", os.O_RDWR)
name = "loop" + str(ioctl(ctl, FREE))
path = "/dev/" + name
image = os.open("/direct.img", os.O_CREAT | os.O_RDWR, 0o600)
page = 4096
os.ftruncate(image, 4 * page)
disk = os.open(path, os.O_RDWR)
ioctl(disk, SET_FD, image)
ioctl(disk, BLOCK_SIZE, page)
direct = os.open(path, os.O_RDWR | os.O_DIRECT)
buffer = mmap.mmap(-1, page)
for mode in (0, 1, 0):
    ioctl(disk, DIRECT_IO, mode)
    assert int(Path(f"/sys/block/{name}/loop/dio").read_text()) == mode
    for offset in [512, 1]:
        try:
            os.pwrite(direct, buffer, offset)
        except OSError as err:
            assert err.errno == errno.EINVAL, err
        else:
            raise AssertionError("unaligned write succeeded")
    os.pwrite(disk, b"b" * page, 0)
    assert os.preadv(direct, [buffer], 0) == page
    assert buffer[:] == b"b" * page
    buffer[:] = b"d" * page
    assert os.pwrite(direct, buffer, 0) == page
    os.fsync(direct)
    assert os.pread(disk, page, 0) == buffer[:]
    assert os.pread(image, page, 0) == buffer[:]
os.close(direct)
ioctl(disk, CLR_FD)
os.close(disk)
os.unlink("/direct.img")
PY
