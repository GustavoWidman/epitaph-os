"""Drive QMP from the serial console, checking the guest side of each step."""
import errno
import fcntl
import glob
import mmap
import os
import select
import struct
import subprocess
import time


def ask(step):
    with open("/dev/console", "w") as console:
        print("usb-test", step, file=console)


def until(test):
    end = time.monotonic() + 4
    while time.monotonic() < end:
        result = test()
        if result:
            return result
        time.sleep(0.01)
    raise AssertionError("timeout waiting for USB device")


def event_node():
    for path in glob.glob("/dev/input/event*"):
        with open(path, "rb", buffering=0) as f:
            bus, *_ = struct.unpack("HHHH", fcntl.ioctl(f, 0x80084502, bytes(8)))
            if bus == 3:
                return path


ask("keyboard")
node = until(event_node)
with open(node, "r+b", buffering=0) as f:
    version, = struct.unpack("I", fcntl.ioctl(f, 0x80044501, bytes(4)))
    assert version == 0x10001
    print(fcntl.ioctl(f, 0x80804506, bytes(128)).split(b"\0")[0])
    assert fcntl.ioctl(f, 0x80604521, bytes(96))[3] & 64
    fcntl.ioctl(f, 0x400445a0, struct.pack("i", 1))
    fcntl.ioctl(f, 0x40084503, struct.pack("II", 200, 40))
    assert fcntl.ioctl(f, 0x80084503, bytes(8)) == struct.pack("II", 200, 40)
    assert fcntl.ioctl(f, 0x80804507, bytes(128)).startswith(b"usb-")
    assert not any(fcntl.ioctl(f, 0x80084509, bytes(8)))
    assert not any(fcntl.ioctl(f, 0x8008451b, bytes(8)))
    with open(node, "rb", buffering=0) as other:
        fcntl.ioctl(other, 0x40044591, 0)
        try:
            other.read(24)
        except OSError as error:
            assert error.errno == errno.ENODEV
        else:
            raise AssertionError("read after EVIOCREVOKE")
    fcntl.ioctl(f, 0x40044590, 1)
    poll = select.poll()
    poll.register(f, select.POLLIN)
    ask("type")
    values = []
    while not values or values[-1] != 0:
        assert poll.poll(2000), "no input"
        for sec, usec, kind, code, value in struct.iter_unpack("qqHHi", f.read(24 * 32)):
            print("event", sec, usec, kind, code, value)
            if (kind, code) == (1, 30):
                values.append(value)
    assert values[0] == 1 and 2 in values
    assert not fcntl.ioctl(f, 0x80604518, bytes(96))[3] & 64
    with open("/dev/console", "w") as console:
        print("EV_KEY KEY_A", *values, file=console)
    f.write(struct.pack("qqHHi", 0, 0, 17, 1, 1) + bytes(24))
    assert fcntl.ioctl(f, 0x80084519, bytes(8))[0] & 2
    fcntl.ioctl(f, 0x40044590, 0)
    ask("remove-keyboard")
    until(lambda: not os.path.exists(node))
    # The LED event can still be readable when the node disappears.
    # Hangup is reported even without an interest in input.
    poll.modify(f, 0)
    assert any(mask & select.POLLHUP for _, mask in poll.poll(1000)), "no keyboard hangup"

before = set(glob.glob("/dev/sd?"))


def ready_disk():
    # Linux devtmpfs can publish the name before the disk accepts opens.
    for path in set(glob.glob("/dev/sd?")) - before:
        try:
            with open(path, "rb", buffering=0):
                return path
        except OSError as error:
            if error.errno not in (errno.ENOENT, errno.ENXIO):
                raise


ask("disk")
disk = until(ready_disk)
link = r"/dev/disk/by-label/USB\x20stick"
if not os.path.exists("/proc/modules"):
    until(lambda: os.path.islink(link))
    assert os.readlink(link) == "../../" + os.path.basename(disk)
at = "/tmp/hotplug"
os.mkdir(at)
subprocess.run(["mount", "-t", "ext4", "-o", "ro", disk, at], check=True)
# Bypass the page cache so each iteration reaches the stick.
fd = os.open(at + "/bad-write", os.O_RDONLY | os.O_DIRECT)
with mmap.mmap(-1, 65536) as buf:
    assert os.preadv(fd, [buf], 0) == len(buf)
    ask("remove-disk")
    end = time.monotonic() + 3
    while time.monotonic() < end:
        try:
            n = os.preadv(fd, [buf], 0)
        except OSError as error:
            assert error.errno in (errno.EIO, errno.ENODEV, errno.ENXIO)
            break
        assert n == len(buf)
    else:
        raise AssertionError("disk still readable")
os.close(fd)
until(lambda: not os.path.exists(disk))
assert not os.path.lexists(link)
subprocess.run(["umount", at], check=True)
