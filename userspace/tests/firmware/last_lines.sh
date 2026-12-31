# The last lines of a kernel that fails are files under the next one. The
# machine starts three times for this test, with the same variables: a crash
# ends the first start, a trial that nobody confirms the second.
case $(uname -r) in
*epitaph*) ;;
*)
    echo "it is about what Epitaph leaves" >&2
    exit 77
    ;;
esac
PYTHONPATH=/libexec/firmware PYTHONDONTWRITEBYTECODE=1 exec /nix/profile/bin/python3 - <<'END'
import time
import zlib

from lib import *

RECORDS = "/sys/fs/pstore"
CRASH = "cfc8fc79-be2e-4ddc-97f0-9f98bfe298a0"


def mount_records():
    run("mount", "-t", "pstore", "pstore", RECORDS)


def records():
    """The texts by the number in the name, which rises with the part."""
    found = {}
    for name in os.listdir(RECORDS):
        start = "dmesg-efi_pstore-"
        if not name.startswith(start):
            sys.exit(f"a file called {name}")
        with open(f"{RECORDS}/{name}") as file:
            found[int(name[len(start) :])] = file.read()
    return found


def say(line):
    with open("/dev/kmsg", "w") as log:
        log.write(line)


mount_records()
found = records()
failures = sorted({number // 100000 for number in found})
if not failures:
    say("the last words before a crash")
    # Until the kernel knows what room the firmware has.
    time.sleep(2)
    with open("/proc/sysrq-trigger", "w") as keys:
        keys.write("c")
if len(failures) == 1:
    say("the last words of a trial")
    time.sleep(3600)

same("the failures", len(failures), 2)
crash, trial = (
    {number // 1000 % 100: text for number, text in found.items() if number // 100000 == failure}
    for failure in failures
)
for parts, words, end in [
    (crash, "the last words before a crash", "Epitaph panic: a crash, as asked at "),
    (trial, "the last words of a trial", "Epitaph resets, as nobody confirmed this boot in time"),
]:
    same("the parts", sorted(parts), list(range(1, len(parts) + 1)))
    for part, text in parts.items():
        head, first = text.split("\n")[:2]
        same("the first line", head, f"Panic#1 Part{part}")
        if len(text) > 1024 or not first.startswith("<"):
            sys.exit(f"part {part}: {text!r}")
    whole = "".join(parts[part].split("\n", 1)[1] for part in sorted(parts, reverse=True))
    if not 0 <= whole.find(words) < whole.find(end):
        sys.exit(f"without {words!r} and then {end!r}: {whole}")
if "nobody confirmed" not in trial[1]:
    sys.exit(f"the first part has not the last line: {trial[1]}")

name = f"{RECORDS}/dmesg-efi_pstore-{max(found)}"
status = os.stat(name)
same("the time", int(status.st_mtime), max(found) // 100000)
same("the mode", status.st_mode, 0o100444)
same("the size", status.st_size, len(found[max(found)]))
same("the directory", os.stat(RECORDS).st_mode, 0o40750)
fails("a new file", errno.EPERM, open, f"{RECORDS}/new", "w")


def variables():
    return [name for name in os.listdir(DIR) if name.endswith(CRASH)]


# Whoever removes a file removes the variable, also with it open.
same("the variables", len(variables()), len(found))
with open(name) as file:
    os.unlink(name)
    same("what is open", file.read(), found[max(found)])
run("umount", RECORDS)
mount_records()
same("the files that are left", len(os.listdir(RECORDS)), len(found) - 1)
for name in os.listdir(RECORDS):
    os.unlink(f"{RECORDS}/{name}")
run("umount", DIR)
mount()
same("the variables that are left", variables(), [])

# What Linux leaves is compressed. Mounted again, the filesystem has it too.
text = "Oops#3 Part1\n" + "".join(f"<4>[{i:5}.000000] line {i}\n" for i in range(50))
packer = zlib.compressobj(9, zlib.DEFLATED, -15)
packed = packer.compress(text.encode()) + packer.flush()
write(path("dump-type0-1-3-1700000000-C", CRASH), packed)
write(path("dump-type0-2-3-1700000000-C", CRASH), packed[:-9])
mount_records()
same("the names", sorted(os.listdir(RECORDS)), [
    "dmesg-efi_pstore-170000000001003",
    "dmesg-efi_pstore-170000000002003.enc.z",
])
with open(f"{RECORDS}/dmesg-efi_pstore-170000000001003") as file:
    same("the text", file.read(), text)
with open(f"{RECORDS}/dmesg-efi_pstore-170000000002003.enc.z", "rb") as file:
    same("what is damaged", file.read(), packed[:-9])
for name in os.listdir(RECORDS):
    os.unlink(f"{RECORDS}/{name}")
END
