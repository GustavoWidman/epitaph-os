# Two hundred messages over twenty connections at once.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import subprocess
import threading
from mail import *

ready()
CONNECTIONS, EACH = 20, 10
failed = []
gate = threading.Barrier(CONNECTIONS)


def send(who):
    try:
        with smtp(THIRD, name="mx.third.test") as client:
            gate.wait()
            for number in range(EACH):
                client.send_message(message("dora@third.test", "alice@one.test", f"burst {who}-{number}."))
    except BaseException as error:
        failed.append((who, repr(error)))


threads = [threading.Thread(target=send, args=[who]) for who in range(CONNECTIONS)]
start = time.monotonic()
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
print(f"taken after {time.monotonic() - start:.1f} s")
assert not failed, failed

client = imap("alice@one.test")
try:
    until("all of them", lambda: len(found(client, "burst ")) >= CONNECTIONS * EACH, 45)
except AssertionError:
    print(len(found(client, "burst ")), "are there")
    print(subprocess.run(["postqueue", "-p"], capture_output=True, text=True).stdout[-1500:])
    raise
print(f"delivered after {time.monotonic() - start:.1f} s")
time.sleep(1)
numbers = found(client, "burst ")
parts = ok(client.fetch(b",".join(numbers), "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])"))
subjects = sorted(part[1].strip() for part in parts if isinstance(part, tuple))
assert subjects == sorted(b"Subject: burst %d-%d." % (who, number) for who in range(CONNECTIONS) for number in range(EACH)), len(subjects)
PY
