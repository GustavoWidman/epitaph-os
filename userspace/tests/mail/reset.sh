# The machine is reset while mail comes in, or while a queue is delivered.
# Whatever the server said it had is there after the next boot, where look.py
# looks for it before the servers start.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import json
import os
import random
import subprocess
import threading
from look import LOOKED, STORE, TAKEN, body
from mail import *

# For the mail before the reset, in seconds. An emulated machine stores six
# messages a second.
LIMIT = 120
ready()


def queue():
    return subprocess.run(["postqueue", "-j"], check=True, capture_output=True, text=True).stdout.splitlines()


def stored():
    return sum(len(os.listdir(f"{STORE}/{folder}")) for folder in ["new", "cur"])


if not os.path.exists(LOOKED):
    imap("bob@one.test").logout()
    taken = open(TAKEN, "w")
    os.fsync(os.open("/var/lib", os.O_RDONLY))
    lock, count = threading.Lock(), 0

    def send(who, limit):
        global count
        with smtp(THIRD, name="mx.third.test") as client:
            for number in range(limit):
                subject = f"reset {who}-{number}."
                client.send_message(message("dora@third.test", "bob@one.test", subject, body(subject)))
                with lock:
                    taken.write(subject + "\n")
                    taken.flush()
                    os.fsync(taken.fileno())
                    count += 1

    def start(connections, limit):
        for who in range(connections):
            threading.Thread(target=send, args=[who, limit], daemon=True).start()

    moment = random.choice(["burst", "delivery", "queue"])
    after = random.randrange(20, 180)
    if moment == "burst":
        start(20, 100000)
        until("some mail", lambda: count >= after, LIMIT)
    elif moment == "delivery":
        start(4, 100000)
        until("some mail", lambda: stored() >= after, LIMIT)
    else:
        # All of it waits, and is then delivered at once.
        subprocess.run(["systemctl", "stop", "dovecot"], check=True)
        start(20, 10)
        until("all of the mail", lambda: count == 200, LIMIT)
        until("a queue", lambda: sum('"deferred"' in line for line in queue()) == 200, LIMIT)
        subprocess.run(["systemctl", "start", "dovecot"], check=True)
        subprocess.run(["postqueue", "-f"], check=True)
        until("some mail", lambda: stored() >= after, LIMIT)
    with open("/dev/console", "w") as console:
        console.write(f"\nreset: {moment} after {after}\nreset: ready\n")
    time.sleep(40)
    raise AssertionError("nobody reset the machine")

looked = json.load(open(LOOKED))
every = looked.pop("all")
with open("/dev/console", "w") as console:
    console.write(f"\nreset: {json.dumps(looked)}\n")
assert looked["taken"] >= 20, looked
assert not looked["missing"] and not looked["broken"] and not looked["unseen"], looked


def nothing_waits():
    subprocess.run(["postqueue", "-f"], check=True)
    time.sleep(0.5)
    return not queue()


# The servers go on with what they have.
until("an empty queue", nothing_waits, 40)
client = imap("bob@one.test")
parts = ok(client.fetch("1:*", "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])"))
subjects = {part[1].decode().strip().removeprefix("Subject: ") for part in parts if isinstance(part, tuple)}
assert set(every) <= subjects, set(every) - subjects
PY
