# The files of efivarfs: what they hold, who may change them, and the
# calls that Linux refuses.
PYTHONPATH=/libexec/firmware PYTHONDONTWRITEBYTECODE=1 exec /nix/profile/bin/python3 - <<'END'
from lib import *

import time

file = path("EpitaphFile")
remove(file)

# An empty file is no variable, and goes away when it is closed.
os.close(os.open(file, os.O_WRONLY | os.O_CREAT, 0o644))
same("an empty file is left", os.path.exists(file), False)

same("write", write(file, b"one"), 7)
same("read", read(file), (KEPT, b"one"))
same("size", os.stat(file).st_size, 7)
same("flags", flags(file), IMMUTABLE)
fails("a second write to an immutable file", errno.EPERM, os.open, file, os.O_WRONLY)
same("mode", oct(os.stat(file).st_mode), "0o100644")
write(file, b"the second")
same("read after a second write", read(file), (KEPT, b"the second"))
write(file, b" and more", KEPT | APPEND)
same("read after appending", read(file), (KEPT, b"the second and more"))
same("size after appending", os.stat(file).st_size, 23)
same("names", f"EpitaphFile-{OURS}" in os.listdir(DIR), True)
same("the GUID in capitals", read(path("EpitaphFile", OURS.upper())), (KEPT, b"the second and more"))
same("the name in capitals", os.path.exists(path("EPITAPHFILE")), False)

fd = os.open(file, os.O_RDONLY)
same("the first bytes", os.read(fd, 6), b"\7\0\0\0th")
same("the next", os.read(fd, 100), b"e second and more")
same("the end", os.read(fd, 100), b"")
os.close(fd)

# Other attributes than those the variable has.
fails("fewer attributes", errno.EINVAL, write, file, b"x", 6)
fails("one that is not to be kept", errno.EINVAL, write, path("EpitaphShort"), b"x", 6)
fails("unknown attributes", errno.EINVAL, write, file, b"x", 0x100)
fd = os.open(file, os.O_WRONLY)
fails("less than the attributes", errno.EINVAL, os.write, fd, b"\7\0\0")
os.close(fd)
same("read after errors", read(file), (KEPT, b"the second and more"))

fails("rename", errno.EPERM, os.rename, file, path("EpitaphOther"))
fails("link", errno.EPERM, os.link, file, path("EpitaphOther"))
fails("mkdir", errno.EPERM, os.mkdir, path("EpitaphDir"))
fails("symlink", errno.EPERM, os.symlink, file, path("EpitaphLink"))
for name in ["short", f"no-{OURS[:-1]}g", f"-{OURS}", f"no{OURS}", f"no-{OURS.replace('-', '0')}"]:
    fails(f"the name {name}", errno.EINVAL, write, f"{DIR}/{name}", b"x")

# Nobody else may write.
child = os.fork()
if child == 0:
    os.setgid(1000)
    os.setuid(1000)
    same("another user reads", read(file), (KEPT, b"the second and more"))
    # One read of a file is two of the variable, the last of its end.
    start = time.monotonic()
    for _ in range(100):
        read(file)
    if time.monotonic() - start < 0.5:
        sys.exit("another user may read as often as it likes")
    fails("another user writes", errno.EACCES, os.open, file, os.O_WRONLY)
    fails("another user removes", errno.EACCES, os.unlink, file)
    fails("another user creates", errno.EACCES, write, path("EpitaphUser"), b"x")
    os._exit(0)
same("the other user", os.waitpid(child, 0)[1], 0)

write(file, b"")
same("the file of a variable that was emptied", os.path.exists(file), False)

write(file, b"again")
found = os.open(file, os.O_RDONLY)
flags(file, 0)
os.unlink(file)
same("a removed file", os.path.exists(file), False)
same("a removed variable", os.read(found, 100), b"")
os.close(found)

# A variable that no list names cannot be changed until it is told so.
order = path("BootOrder", GLOBAL)
strange = path("EpitaphStrange")
write(strange, b"x")
run("umount", DIR)
run("mount", "-t", "efivarfs", "efivarfs", DIR)
same("a found variable is immutable", flags(strange), IMMUTABLE)
fails("remove an immutable one", errno.EPERM, os.unlink, strange)
fails("write an immutable one", errno.EPERM, os.open, strange, os.O_WRONLY)
fails("a flag it has not", errno.EOPNOTSUPP, flags, strange, 0x20)
same("a known variable is not", flags(order) if os.path.exists(order) else 0, 0)
remove(strange)

room = os.statvfs(DIR)
same("block size", room.f_bsize, 1)
if not 0 < room.f_bavail <= room.f_bfree < room.f_blocks:
    sys.exit(f"statfs: {room}")
same("type", run("stat", "-f", "-c", "%t", DIR), "de5e81e4\n")
END
