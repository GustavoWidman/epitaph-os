# A hard link needs a new directory block when every entry is full.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mkdir /names
truncate -s 16M /names.img
mkfs.ext4 -q -F -b 4096 -O ^dir_index /names.img
mount -t ext4 -o loop /names.img /names
/nix/profile/bin/python3 - <<'PY'
import errno
import os

os.chdir("/names")
os.mkdir("links")
with open("victim", "wb") as victim, open("filler", "wb") as filler:
    os.posix_fallocate(victim.fileno(), 0, 16 * 4096)
    # Leave room for metadata. Fill the rest with long names in a
    # linear directory so the next link needs exactly one more block.
    size = (os.statvfs(".").f_bfree - 96) * 4096
    os.posix_fallocate(filler.fileno(), 0, size)
    for i in range(4096):
        name = f"links/{i:0255d}"
        try:
            os.link("filler", name)
        except OSError as error:
            assert error.errno == errno.ENOSPC, error
            break
    else:
        raise AssertionError("directory never ran out of space")
    assert not os.path.exists(name)
    os.fsync(filler.fileno())

    # Leave an orphan for the next commit, and one block freed by
    # the running transaction. Retry without an intervening sync.
    os.unlink("victim")
    victim.close()
    filler.truncate(size - 4096)
    # Sixteen entries of 264 bytes need two blocks, so the one
    # returned by truncate alone cannot suffice.
    for j in range(i, i + 16):
        os.link("filler", f"links/{j:0255d}")
    assert os.path.samefile("filler", name)
PY
umount /names
e2fsck -fn /names.img
rm /names.img
rmdir /names
