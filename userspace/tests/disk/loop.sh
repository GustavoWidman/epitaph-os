# The loop control device and the two generations of the loop ABI.
set -eu
mountpoint -q /sys || mount -t sysfs none /sys
mkdir /ram
mount -t tmpfs none /ram
/nix/profile/bin/python3 - <<'PY'
import errno, os, socket, struct
from fcntl import ioctl
from pathlib import Path

ADD, REMOVE, FREE = 0x4c80, 0x4c81, 0x4c82
(SET_FD, CLR_FD, SET_STATUS, GET_STATUS, SET_STATUS64, GET_STATUS64,
 CHANGE_FD, CAPACITY, DIRECT_IO, BLOCK_SIZE, CONFIGURE) = range(0x4c00, 0x4c0b)
READ_ONLY, AUTOCLEAR, PARTSCAN, DIRECT = 1, 4, 8, 16
BLKGETSIZE64, BLKSSZGET, BLKFLSBUF = 0x80081272, 0x1268, 0x1261
BLKDISCARD, BLKZEROOUT = 0x1277, 0x127f
info = struct.Struct("5Q4I64s64s32s2Q")
# __kernel_old_dev_t is 32 bits on arm64 and 64 on x86.
arm = os.uname().machine == "aarch64"
old = struct.Struct("iIQI4i64s32s4x2Q8x" if arm else "i4xQQQ4i64s32s2Q8x")
page = 4096

def refused(error, call, *args):
    try:
        call(*args)
    except OSError as err:
        assert err.errno == error, (err, error, args[:2])
    else:
        raise AssertionError((error, args[:2]))

def status(offset=0, limit=0, flags=0, crypt=0):
    return info.pack(0, 0, 0, offset, limit, 0, crypt, 0, flags,
                     b"image", b"", b"", 0, 0)

def config(fd, block=0, **args):
    return struct.pack("II", fd, block) + status(**args) + bytes(64)

def get(fd):
    return info.unpack(ioctl(fd, GET_STATUS64, bytes(info.size)))

def size(fd):
    return struct.unpack("Q", ioctl(fd, BLKGETSIZE64, bytes(8)))[0]

ctl = os.open("/dev/loop-control", os.O_RDWR)
assert os.fstat(ctl).st_rdev == os.makedev(10, 237)
assert "  7 loop" in Path("/proc/devices").read_text()
assert "237 loop-control" in Path("/proc/misc").read_text()
assert ioctl(ctl, FREE) == 0
number = 27
name = f"loop{number}"
path = "/dev/" + name
sys = Path("/sys/block") / name
NETLINK_KOBJECT_UEVENT = 15
events = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_KOBJECT_UEVENT)
events.bind((0, 1))
events.settimeout(2)
def expect(action):
    while True:
        event = events.recv(8192).decode().split("\0")
        if f"DEVNAME={name}" in event and f"ACTION={action}" in event:
            assert "SUBSYSTEM=block" in event and "DEVTYPE=disk" in event, event
            assert "MAJOR=7" in event and f"MINOR={number}" in event, event
            return

assert ioctl(ctl, ADD, number) == number
expect("add")
refused(errno.EEXIST, ioctl, ctl, ADD, number)
assert os.stat(path).st_rdev == os.makedev(7, number)
assert (sys / "dev").read_text() == f"7:{number}\n"
assert not (sys / "loop").exists()
ahead = sys / "bdi/read_ahead_kb"
saved = ahead.read_text()
ahead.write_text("2048\n")
assert (sys / "queue/read_ahead_kb").read_text() == "2048\n"
ahead.write_text(saved)
disk = os.open(path, os.O_RDWR)
refused(errno.EBUSY, ioctl, ctl, REMOVE, number)
for cmd in [CLR_FD, CAPACITY, DIRECT_IO, BLOCK_SIZE]:
    refused(errno.ENXIO, ioctl, disk, cmd, 1)
refused(errno.EINVAL, ioctl, disk, GET_STATUS64, 0)
refused(errno.ENXIO, get, disk)
refused(errno.EFAULT, ioctl, disk, SET_STATUS64, 0)
refused(errno.EBADF, ioctl, disk, SET_FD, disk)
empty = os.open("/dev/loop1", os.O_RDONLY)
refused(errno.EINVAL, ioctl, disk, SET_FD, empty)
os.close(empty)
refused(errno.EBADF, ioctl, disk, CHANGE_FD, -1)
# A type error precedes the busy check for a directory.
directory = os.open("/", os.O_RDONLY)
refused(errno.EINVAL, ioctl, disk, SET_FD, directory)
image = os.open("/loop-image", os.O_CREAT | os.O_RDWR, 0o600)
os.ftruncate(image, page * 10 + 9)
for bad in [dict(flags=2), dict(crypt=1), dict(block=1000)]:
    refused(errno.EINVAL, ioctl, disk, CONFIGURE, config(image, **bad))
refused(errno.EOVERFLOW, ioctl, disk, CONFIGURE, config(image, offset=1 << 63))
exclusive = os.open(path, os.O_RDWR | os.O_EXCL)
refused(errno.EBUSY, os.open, path, os.O_RDWR | os.O_EXCL)
refused(errno.EBUSY, ioctl, disk, SET_FD, image)
ioctl(exclusive, CONFIGURE, config(image, 1024, offset=page, limit=page*4+7))
expect("change")
refused(errno.EBUSY, ioctl, disk, BLOCK_SIZE, page)
os.close(exclusive)
refused(errno.EBADF, ioctl, disk, SET_FD, -1)
refused(errno.EBUSY, ioctl, disk, SET_FD, image)
refused(errno.EINVAL, ioctl, disk, SET_FD, directory)
os.close(directory)
refused(errno.EINVAL, ioctl, disk, CHANGE_FD, image)
assert size(disk) == 4*page
assert struct.unpack("I", ioctl(disk, BLKSSZGET, bytes(4)))[0] == 1024
st = os.fstat(image)
assert get(disk)[:9] == (st.st_dev, st.st_ino, 0, page, page*4+7, number, 0, 0, 0)
assert get(disk)[9].rstrip(b"\0") == b"image"
for key, value in dict(offset=page, sizelimit=page*4+7, autoclear=0,
                       backing_file="/loop-image", partscan=0, dio=0).items():
    assert (sys / "loop" / key).read_text().strip() == str(value), key
assert name in Path("/proc/partitions").read_text()
os.pwrite(disk, b"a" * (4*page), 0)
os.fsync(disk)
assert os.pread(image, page, page) == b"a" * page
for index, cmd in enumerate([BLKDISCARD, BLKZEROOUT], 1):
    ioctl(disk, cmd, struct.pack("QQ", index * page, page))
ioctl(disk, BLKFLSBUF)
assert os.pread(disk, page*4, 0) == b"a"*page + bytes(2*page) + b"a"*page
ioctl(disk, BLOCK_SIZE, 0)
assert struct.unpack("I", ioctl(disk, BLKSSZGET, bytes(4)))[0] == 512
ioctl(disk, BLOCK_SIZE, page)
refused(errno.EINVAL, ioctl, disk, BLOCK_SIZE, 513)
ioctl(disk, DIRECT_IO, 1)
assert get(disk)[8] == DIRECT
ioctl(disk, SET_STATUS64, status(offset=1, flags=READ_ONLY | AUTOCLEAR | PARTSCAN))
assert get(disk)[8] == AUTOCLEAR | PARTSCAN
refused(errno.EINVAL, ioctl, disk, DIRECT_IO, 1)
legacy = bytearray(ioctl(disk, GET_STATUS, bytes(old.size)))
assert old.unpack(legacy)[4] == 1
struct.pack_into("i", legacy, 32 if arm else 44, 0)
ioctl(disk, SET_STATUS, legacy)
assert get(disk)[8] == PARTSCAN
os.ftruncate(image, 8*page+1)
assert size(disk) == 10*page
ioctl(disk, CAPACITY)
assert size(disk) == 8*page
other = os.open(path, os.O_RDONLY)
ioctl(disk, CLR_FD)
assert get(other)[8] == PARTSCAN | AUTOCLEAR
os.close(other)
os.close(disk)
disk = os.open(path, os.O_RDONLY)
refused(errno.ENXIO, get, disk)
ioctl(disk, SET_FD, image)
assert get(disk)[8] == READ_ONLY
stacked = os.open("/dev/loop1", os.O_RDONLY)
ioctl(stacked, SET_FD, disk)
assert size(stacked) == size(disk)
assert os.pread(stacked, page, 0) == os.pread(image, page, 0)
refused(errno.EBADF, ioctl, disk, CHANGE_FD, stacked)
ioctl(stacked, CLR_FD)
os.close(stacked)
replacement = os.open("/ram/replacement", os.O_CREAT | os.O_RDWR, 0o600)
refused(errno.EINVAL, ioctl, disk, CHANGE_FD, replacement)
os.ftruncate(replacement, 8*page)
ioctl(disk, CHANGE_FD, replacement)
assert get(disk)[1] == os.fstat(replacement).st_ino
ioctl(disk, DIRECT_IO, 1)
assert get(disk)[8] == READ_ONLY | DIRECT
ioctl(disk, CLR_FD)
refused(errno.ENXIO, get, disk)
os.close(disk)
ioctl(ctl, REMOVE, number)
expect("remove")
assert not sys.exists() and not os.path.exists(path)
refused(errno.ENODEV, ioctl, ctl, REMOVE, number)
os.unlink("/loop-image")
os.unlink("/ram/replacement")
PY
umount /ram
rmdir /ram
