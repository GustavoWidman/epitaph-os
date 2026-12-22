# Threads that use variables at once, beside programs that keep every
# CPU busy with vectors and memory.
PYTHONPATH=/libexec/firmware PYTHONDONTWRITEBYTECODE=1 exec /nix/profile/bin/python3 - <<'END'
from lib import *

import threading

THREADS = 4
ROUNDS = 12
load = [
    subprocess.Popen([sys.executable, "-c", """
import hashlib, struct
data = bytearray(1 << 20)
first = hashlib.sha256(data).digest()
value = 1.0
while True:
    assert hashlib.sha256(bytearray(1 << 20)).digest() == first
    for n in range(1000):
        value = value * 1.5 + n if value < 1e9 else 1.0
"""]) for _ in range(os.cpu_count())]
problems = []


def work(number):
    file = path(f"EpitaphThread{number}")
    try:
        for n in range(ROUNDS):
            data = f"{number} {n} ".encode() * (n + 1)
            write(file, data)
            if read(file) != (KEPT, data):
                problems.append(f"thread {number}, round {n}: {read(file)}")
        remove(file)
    except OSError as err:
        problems.append(f"thread {number}: {err}")


threads = [threading.Thread(target=work, args=[n]) for n in range(THREADS)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
for program in load:
    if program.poll() is not None:
        problems.append(f"the load ended with {program.returncode}")
    program.kill()
    program.wait()
if problems:
    sys.exit("; ".join(problems))
END
