# A python3 program that hashes, matches, runs two threads, pipes through a
# subprocess, lists its descriptors and shares a file mapping.
PATH=/nix/profile/bin:/bin
cat > /tmp/program.py <<'PROGRAM'
import hashlib, json, mmap, os, re, subprocess, threading

digest = hashlib.sha256(b"abc").hexdigest()
assert digest == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", digest

match = re.fullmatch(r"(\w+)-(\d+)\.(\d+)", "python-3.13")
assert match and match.groups() == ("python", "3", "13"), match

totals = [0, 0]
def work(slot):
    for i in range(2000):
        totals[slot] += i
threads = [threading.Thread(target=work, args=(slot,)) for slot in range(2)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
assert totals == [1999000, 1999000], totals

child = subprocess.run(["tr", "a-z", "A-Z"], input=b"piped", capture_output=True, check=True)
assert child.stdout == b"PIPED", child.stdout

fds = sorted(int(fd) for fd in os.listdir("/proc/self/fd"))
assert fds[:3] == [0, 1, 2], fds

with open("/tmp/shared", "w+b") as file:
    file.write(b"\0" * 4096)
    file.flush()
    with mmap.mmap(file.fileno(), 4096, mmap.MAP_SHARED) as shared:
        shared[:5] = b"hello"
        shared.flush()
    file.seek(0)
    assert file.read(5) == b"hello"
os.remove("/tmp/shared")

print(json.dumps({"ok": True}))
PROGRAM
out=$(python3 /tmp/program.py 2>&1)
rm -f /tmp/program.py
[ "$out" = '{"ok": true}' ] || { echo "the program printed: $out" >&2; exit 1; }
