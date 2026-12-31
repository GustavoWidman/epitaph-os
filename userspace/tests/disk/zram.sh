# Disks in memory: how one comes and goes, what its files say of the pages on
# it, and ext4 there.
set -eu
PATH=/nix/profile/disk:/nix/profile/bin:/bin
mountpoint -q /sys || /bin/mount -t sysfs none /sys
python3 - <<'PY'
import errno, os, random, stat, struct, subprocess
from fcntl import ioctl
from pathlib import Path

BLKRRPART, BLKFLSBUF, BLKSSZGET = 0x125f, 0x1261, 0x1268
BLKDISCARD, BLKZEROOUT, BLKPBSZGET = 0x1277, 0x127f, 0x127b
page = 4096
control = Path("/sys/class/zram-control")
random = random.Random(1)

def refused(error, call, *args):
    try:
        call(*args)
    except OSError as err:
        assert err.errno == error, (err, error, args)
    else:
        raise AssertionError((error, args))

def write(path, text):
    # In one call, whose error Python does not lose.
    file = os.open(path, os.O_WRONLY)
    try:
        assert os.write(file, text.encode()) == len(text)
    finally:
        os.close(file)

number = int((control / "hot_add").read_text())
other = int((control / "hot_add").read_text())
assert other == number + 1, (number, other)
write(control / "hot_remove", f"{other}\n")
refused(errno.ENODEV, write, control / "hot_remove", str(other))
refused(errno.EINVAL, write, control / "hot_remove", "-1")
assert not os.path.exists(f"/dev/zram{other}")

name = f"zram{number}"
path = f"/dev/{name}"
sys = Path("/sys/block") / name
modes = [(control / "hot_add", 0o400), (control / "hot_remove", 0o200),
         (sys / "reset", 0o200), (sys / "mem_limit", 0o200),
         (sys / "disksize", 0o644), (sys / "mm_stat", 0o444)]
for file, mode in modes:
    assert stat.S_IMODE(os.stat(file).st_mode) == mode, file
node = os.stat(path)
assert stat.S_ISBLK(node.st_mode) and os.minor(node.st_rdev) == number
assert f"{os.major(node.st_rdev):3} zram" in Path("/proc/devices").read_text()

def says(file):
    return (sys / file).read_text().strip()

def numbers(file):
    return [int(word) for word in says(file).split()]

def pages():
    """The pages on the disk, those of one word and those that take a frame."""
    stat = numbers("mm_stat")
    assert len(stat) == 9 and stat[0] % page == 0 and stat[2] % page == 0, stat
    return stat[0] // page, stat[5], stat[7]

# Without a size.
assert [says(file) for file in ("disksize", "initstate", "size")] == ["0"] * 3
assert numbers("mm_stat") == [0] * 9
assert Path(path).read_bytes() == b""
default = says("comp_algorithm")
refused(errno.EINVAL, write, sys / "comp_algorithm", "none-of-them")
write(sys / "comp_algorithm", "lz4\n")
assert "[lz4]" in says("comp_algorithm").split()
refused(errno.EINVAL, write, sys / "disksize", "0")
refused(errno.EINVAL, write, sys / "compact", "1")

# A size, once.
write(sys / "disksize", "16383K\n")
assert says("disksize") == str(16 << 20) and says("initstate") == "1"
assert says("size") == str(16 << 11)
refused(errno.EBUSY, write, sys / "disksize", "8M")
refused(errno.EBUSY, write, sys / "comp_algorithm", "lz4")
write(sys / "compact", "1")

disk = os.open(path, os.O_RDWR)
for call in BLKSSZGET, BLKPBSZGET:
    assert struct.unpack("I", ioctl(disk, call, bytes(4)))[0] == page
refused(errno.EINVAL, ioctl, disk, BLKRRPART)
assert os.pread(disk, 3 * page, 5 * page) == bytes(3 * page)

# Pages of each kind.
def text(seed):
    line = f"line {seed} of a page that becomes smaller\n".encode()
    return (line * page)[:page]

def put(first, data):
    assert os.pwrite(disk, data, first * page) == len(data)
    os.fsync(disk)

def get(first, count):
    ioctl(disk, BLKFLSBUF)
    return os.pread(disk, count * page, first * page)

same = b"abcd" * (page // 4)
noise = random.randbytes(8 * page)
texts = b"".join(map(text, range(64)))
put(0, same * 4 + noise + texts)
assert get(0, 76) == same * 4 + noise + texts
assert pages() == (76, 4, 8), says("mm_stat")
original, packed, used, limit, most, *_ = numbers("mm_stat")
assert 8 * page < packed < 20 * page and packed <= used + page <= 40 * page
assert most >= used and limit == 0

# Over each other.
put(2, noise[:page] + texts[:page] + same)
model = same * 2 + noise[:page] + texts[:page] + same + noise[page:] + texts
assert get(0, 76) == model
assert pages() == (76, 3, 8), says("mm_stat")

# What is of no use any more.
freed = numbers("io_stat")[3]
ioctl(disk, BLKDISCARD, struct.pack("QQ", 4 * page, 6 * page))
assert numbers("io_stat")[3] == freed + 6
ioctl(disk, BLKZEROOUT, struct.pack("QQ", 70 * page, 2 * page))
model = model[:4 * page] + bytes(6 * page) + model[10 * page:70 * page] \
    + bytes(2 * page) + model[72 * page:]
assert get(0, 76) == model
assert pages()[2] == 3, says("mm_stat")
write(sys / "mem_used_max", "0")
_, _, used, _, most, *_ = numbers("mm_stat")
assert used == most
refused(errno.EINVAL, write, sys / "mem_used_max", "1")

# No more than it may take. What was there stays.
write(sys / "mem_limit", "100K")
assert numbers("mm_stat")[3] == 100 << 10
failed = numbers("io_stat")[1]
try:
    os.pwrite(disk, random.randbytes(1 << 20), 1 << 20)
except OSError as error:
    # The one who writes may hear of it as early as that.
    assert error.errno == errno.EIO, error
refused(errno.EIO, os.fsync, disk)
assert numbers("io_stat")[1] > failed
assert get(0, 76) == model
write(sys / "mem_limit", "0")
put(256, noise)
assert get(256, 8) == noise

# Several at once, each with pages of its own.
def writer(seed):
    own = __import__("random").Random(seed)
    first, count = 512 + seed * 256, 256
    file = os.open(path, os.O_RDWR | os.O_DIRECT)
    import mmap
    memory = mmap.mmap(-1, page)
    has = {}
    for _ in range(1000):
        at = first + own.randrange(count)
        if at in has and own.random() < 0.5:
            assert os.preadv(file, [memory], at * page) == page
            assert memory[:] == has[at], at
            continue
        has[at] = own.choice([text(at), own.randbytes(page), own.randbytes(4) * 1024])
        memory[:] = has[at]
        assert os.pwritev(file, [memory], at * page) == page

children = []
for seed in range(8):
    child = os.fork()
    if child == 0:
        try:
            writer(seed)
        except BaseException as error:
            print("writer", seed, repr(error), flush=True)
            os._exit(1)
        os._exit(0)
    children.append(child)
assert [os.waitpid(child, 0)[1] for child in children] == [0] * 8

# It does not keep another kernel from starting.
survey = Path("/sys/kernel/epitaph_handover")
if survey.exists():
    assert name not in survey.read_text()

# Its size stays while somebody has it open.
refused(errno.EBUSY, write, sys / "reset", "1")
refused(errno.EBUSY, write, control / "hot_remove", str(number))
os.close(disk)
refused(errno.EINVAL, write, sys / "reset", "0")
write(sys / "reset", "1\n")
assert [says(file) for file in ("disksize", "initstate", "size")] == ["0"] * 3
assert numbers("mm_stat") == [0] * 9

# The same pages on a disk with another algorithm. Pages of words come to less
# there, and a reset takes the choice away.
words = "disk page memory kernel frame byte table entry place number".split()
prose = " ".join(random.choice(words) for _ in range(100_000)).encode()[:64 * page]
sizes = {}
for algorithm in "lz4", "zstd":
    write(sys / "comp_algorithm", algorithm)
    assert f"[{algorithm}]" in says("comp_algorithm").split()
    write(sys / "disksize", "16M")
    disk = os.open(path, os.O_RDWR)
    put(0, same * 4 + noise + texts + prose)
    assert get(0, 140) == same * 4 + noise + texts + prose, algorithm
    assert pages() == (140, 4, 8), says("mm_stat")
    sizes[algorithm] = numbers("mm_stat")[1]
    os.close(disk)
    write(sys / "reset", "1")
    assert says("comp_algorithm") == default
assert sizes["zstd"] < sizes["lz4"], sizes

# A filesystem.
def run(*command):
    subprocess.run(command, check=True)
os.mkdir("/memory")
files = {n: texts * n + noise for n in range(1, 12)}
for algorithm in "lz4", "zstd":
    write(sys / "comp_algorithm", algorithm)
    write(sys / "disksize", "64M")
    with open(path, "rb") as empty:
        assert empty.read(1 << 20) == bytes(1 << 20)
    run("mkfs.ext4", "-q", path)
    run("mount", "-t", "ext4", path, "/memory")
    refused(errno.EBUSY, write, sys / "reset", "1")
    for n, data in files.items():
        Path(f"/memory/{n}").write_bytes(data)
    run("umount", "/memory")
    run("e2fsck", "-fn", path)
    run("mount", "-t", "ext4", path, "/memory")
    for n, data in files.items():
        assert Path(f"/memory/{n}").read_bytes() == data, (algorithm, n)
    run("umount", "/memory")
    original, packed, *_ = numbers("mm_stat")
    assert packed * 3 < original, (algorithm, packed, original)
    write(sys / "reset", "1")
os.rmdir("/memory")

write(control / "hot_remove", str(number))
assert not sys.exists() and not os.path.exists(path)
PY
