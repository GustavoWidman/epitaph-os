# The files that name the file under a loop device and the device under a mount
# show the bytes of the name, which need not be UTF-8.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || mount -t sysfs none /sys
mkdir /raw
truncate -s 16M /raw/image
mkfs.ext4 -q -F -b 4096 /raw/image
/nix/profile/bin/python3 - <<'PY'
import ctypes
import os
import subprocess

NAME = b"\xff-\xc3-\xc3\xa9"
image, device, there = b"/raw/" + NAME, b"/raw/dev-" + NAME, b"/raw/there"
os.rename(b"/raw/image", image)
loop = subprocess.check_output([b"losetup", b"-f", b"--show", image]).strip()
try:
    with open(b"/sys/block/" + os.path.basename(loop) + b"/loop/backing_file", "rb") as file:
        text = file.read()
    assert text == image + b"\n", text
    os.symlink(loop, device)
    os.mkdir(there)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(device, there, b"ext4", 0, None) != 0:
        raise OSError(ctypes.get_errno(), "mount")
    with open("/proc/self/mounts", "rb") as file:
        lines = [line.split()[:3] for line in file]
    libc.umount2(there, 0)
    assert [device, there, b"ext4"] in lines, lines
finally:
    subprocess.check_call([b"losetup", b"-d", loop])
PY
rm -r /raw
