"""What the tests of the firmware's variables share."""

import errno
import fcntl
import os
import struct
import subprocess
import sys

PROGRAMS = "/nix/profile/bin"
DIR = "/sys/firmware/efi/efivars"
OURS = "5a3dd5c6-3f0c-4a71-9e59-6c1f3a9f0e27"
GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
# Kept, and there for the firmware before the start and for the system.
KEPT = 7
APPEND = 0x40

GETFLAGS = 0x80086601
SETFLAGS = 0x40086602
IMMUTABLE = 0x10


def mount():
    os.environ["PATH"] = f"{PROGRAMS}:{PROGRAMS[:-3]}sbin:/bin:/sbin"
    if not os.path.isdir("/sys/firmware"):
        run("mount", "-t", "sysfs", "sysfs", "/sys")
    if not os.path.ismount(DIR):
        run("mount", "-t", "efivarfs", "efivarfs", DIR)


def run(*command, status=0):
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if done.returncode != status:
        sys.exit(f"{' '.join(command)}: status {done.returncode}: {done.stdout}")
    return done.stdout


def path(name, vendor=OURS):
    return f"{DIR}/{name}-{vendor}"


def write(file, data, attributes=KEPT):
    """One write, as the firmware takes a variable whole. A file that is there
    has to be told first that it may change."""
    if os.path.exists(file):
        flags(file, 0)
    fd = os.open(file, os.O_WRONLY | os.O_CREAT, 0o644)
    try:
        return os.write(fd, struct.pack("<I", attributes) + data)
    finally:
        os.close(fd)


def read(file):
    """The attributes and the contents."""
    with open(file, "rb") as opened:
        data = opened.read()
    return struct.unpack_from("<I", data)[0], data[4:]


def flags(file, wanted=None):
    fd = os.open(file, os.O_RDONLY)
    try:
        if wanted is not None:
            fcntl.ioctl(fd, SETFLAGS, struct.pack("<Q", wanted))
        return struct.unpack("<Q", fcntl.ioctl(fd, GETFLAGS, bytes(8)))[0]
    finally:
        os.close(fd)


def remove(file):
    if os.path.exists(file):
        flags(file, 0)
        os.unlink(file)


def same(what, got, wanted):
    if got != wanted:
        sys.exit(f"{what}: {got!r}, not {wanted!r}")


def fails(what, wanted, call, *args):
    try:
        call(*args)
    except OSError as err:
        same(what, errno.errorcode[err.errno], errno.errorcode[wanted])
    else:
        sys.exit(f"{what}: no error")


mount()
