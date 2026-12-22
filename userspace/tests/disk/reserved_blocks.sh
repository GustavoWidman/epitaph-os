# The blocks reserved for root are kept from everyone else, but not from the
# user or group that `resuid=` or `resgid=` names.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /reserved
truncate -s 32M /reserved.img
mkfs.ext4 -q -F -b 4096 -m 20 -N 4096 /reserved.img
mount -t ext4 -o loop /reserved.img /reserved
chmod 777 /reserved
/nix/profile/bin/python3 - <<'PY'
import errno
import os
import subprocess

RESERVED = (32 << 20) // 4096 // 5
SPARE = 64


def free():
    return os.statvfs("/reserved").f_bfree


def as_user(what, uid=1000, gid=1000):
    """Runs `what` as a user without privileges until the disk is full."""
    pid = os.fork()
    if pid == 0:
        os.setgroups([])
        os.setresgid(gid, gid, gid)
        os.setresuid(uid, uid, uid)
        try:
            what()
        except OSError as err:
            os._exit(0 if err.errno == errno.ENOSPC else 1)
        os._exit(2)
    status = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
    assert status == 0, f"{what.__name__}: {status}"


def fill(name="/reserved/data"):
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o666)
    while True:
        os.write(fd, bytes(65536))


def allocate():
    fd = os.open("/reserved/allocated", os.O_WRONLY | os.O_CREAT)
    for at in range(100000):
        os.posix_fallocate(fd, at * 65536, 65536)


def directories():
    for i in range(100000):
        os.mkdir(f"/reserved/{i}")


def kept(what):
    left = free()
    assert left >= RESERVED, f"{what} left {left} of {RESERVED} blocks"
    return left


as_user(fill)
os.sync()
left = kept("writing")
assert left <= RESERVED + 512, f"only {left} blocks were left"
as_user(allocate)
kept("allocating")
as_user(directories)
os.sync()
kept("making directories")

# A file needs no block of its own, so it can still be made.
os.mkdir("/reserved/room")
os.chmod("/reserved/room", 0o777)
before = free()


def touch():
    os.close(os.open("/reserved/room/empty", os.O_CREAT | os.O_WRONLY))
    raise OSError(errno.ENOSPC, "done")


as_user(touch)
fd = os.open("/reserved/root", os.O_WRONLY | os.O_CREAT)
os.write(fd, bytes(1 << 20))
os.fsync(fd)
assert free() <= before - 256, "root did not get the reserved blocks"

for option, ids in (("resuid=1001", (1001, 1000)), ("resgid=1002", (1000, 1002))):
    before = free()
    subprocess.run(["mount", "-o", f"remount,{option}", "/reserved"], check=True)
    name = f"/reserved/room/{option}"

    def some():
        fd = os.open(name, os.O_WRONLY | os.O_CREAT)
        os.write(fd, bytes(1 << 20))
        os.fsync(fd)
        raise OSError(errno.ENOSPC, "done")

    as_user(some, *ids)
    assert free() <= before - 256, f"{option} gave no reserved blocks"
PY
umount /reserved
e2fsck -fn /reserved.img
rm /reserved.img
rmdir /reserved
