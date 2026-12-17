"""Time 1 MiB direct reads of the disk suite's 100 MiB fixture."""
import mmap
import os
import time


def reads(device):
    """Count reads, 512-byte sectors and cumulative read time on the partition."""
    with open("/proc/diskstats") as stats:
        for row in stats:
            fields = row.split()
            if (int(fields[0]), int(fields[1])) == (os.major(device), os.minor(device)):
                return int(fields[3]), int(fields[5]), int(fields[6])
    raise AssertionError("root partition missing from diskstats")


chunk = 1 << 20
fd = os.open("/fixtures/random", os.O_RDONLY | os.O_DIRECT)
size = os.fstat(fd).st_size
assert size == 100 * chunk
with mmap.mmap(-1, chunk) as buf:
    buf[:] = bytes(chunk)
    device = os.fstat(fd).st_dev
    before = reads(device)
    start = time.monotonic_ns()
    for at in range(0, size, chunk):
        assert os.preadv(fd, [buf], at) == chunk
    elapsed = time.monotonic_ns() - start
    after = reads(device)
os.close(fd)
with open("/dev/console", "w") as console:
    print("bench usb_sequential", 100 * 10**9 // elapsed, "MiB/s", file=console)
    requests, sectors, millis = (end - start for start, end in zip(before, after))
    print("USB reads", requests, "requests", sectors, "sectors", millis, "ms", file=console)
    print("USB reference", os.uname().release, file=console)
