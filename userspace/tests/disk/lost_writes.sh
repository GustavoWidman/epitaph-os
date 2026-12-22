# Data that the disk did not take fails an fsync once for everyone who had the
# file open, whoever wrote it, and for one who opens it later only if nobody
# was told. A file that such a write made longer stays so. Block 9 of /bad-write
# on the spare disk does not write.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || mount -t sysfs none /sys
mkdir /lost
mount -t ext4 "$(findfs LABEL=spare)" /lost
/nix/profile/bin/python3 - <<'PY'
import errno
import mmap
import os

BAD = 9 * 4096
SIZE = 16 * 4096


def opened():
    return os.open("/lost/bad-write", os.O_RDWR)


def lost(sync, *arguments):
    try:
        sync(*arguments)
    except OSError as err:
        assert err.errno == errno.EIO, err
        return True
    return False


def expect(what, got, want):
    assert got == want, f"{what}: {got}, not {want}"


writer, other = opened(), opened()
os.pwrite(writer, b"lost", BAD)
expect("fsync by the writer", lost(os.fsync, writer), True)
expect("again", lost(os.fsync, writer), False)
expect("fsync by the other", lost(os.fsync, other), True)
expect("its fdatasync", lost(os.fdatasync, other), False)
late = opened()
expect("fsync after a later open", lost(os.fsync, late), False)

os.pwrite(writer, b"gone", BAD)
os.sync()
latest = opened()
for name, fd in (("latest", latest), ("late", late), ("writer", writer)):
    expect(f"fsync by the {name} after sync", lost(os.fsync, fd), True)
    expect(f"the {name} again", lost(os.fsync, fd), False)

with mmap.mmap(other, SIZE) as shared:
    expect("msync", lost(shared.flush), True)
    expect("fsync after msync", lost(os.fsync, other), False)
    shared[BAD] = 1
    expect("msync of a store", lost(shared.flush), True)
    expect("msync again", lost(shared.flush), False)
expect("fsync after a store", lost(os.fsync, writer), True)

dsync = os.open("/lost/bad-write", os.O_RDWR | os.O_DSYNC)
expect("a write to another block", lost(os.pwrite, dsync, b"here", 0), False)
expect("a synchronous write", lost(os.pwrite, dsync, b"lost", BAD), True)
expect("the next one", lost(os.pwrite, dsync, b"here", 0), False)

# The file gets the block again, which is still next to its last one.
os.ftruncate(writer, BAD)
os.sync()
os.pwrite(writer, b"longer", BAD)
expect("fsync of a longer file", lost(os.fsync, writer), True)
PY
umount /lost
mount -t ext4 "$(findfs LABEL=spare)" /lost
length=$(stat -c %s /lost/bad-write)
[ "$length" = $((9 * 4096 + 6)) ] || { echo "the file is $length bytes long"; exit 1; }
umount /lost
rmdir /lost
