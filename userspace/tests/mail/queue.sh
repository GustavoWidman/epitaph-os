# Mail that has to wait, and what an administrator does with it.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import base64
import hashlib
import json
import random
import subprocess
import threading
from mail import *

ready()


def run(*command):
    done = subprocess.run(command, capture_output=True, text=True)
    assert done.returncode == 0, done
    return done.stdout


def queued(to):
    entries = [json.loads(line) for line in run("postqueue", "-j").splitlines()]
    return [entry for entry in entries if any(who["address"] == to for who in entry["recipients"])]


# Something listens at that address and never says a word.
run("ip", "address", "add", "192.0.2.9/32", "dev", "lo")
silent = socket.create_server(("192.0.2.9", 25))
with submit("alice@one.test") as client:
    for turn in range(3):
        client.send_message(message("alice@one.test", f"nobody{turn}@dead.test", f"waits {turn}"))


def deferred(turn):
    entries = queued(f"nobody{turn}@dead.test")
    return entries and entries[0]["queue_name"] == "deferred" and entries[0]


first = [until(f"deferral {turn}", lambda: deferred(turn)) for turn in range(3)]
print(first[0]["recipients"][0]["delay_reason"])

run("postsuper", "-h", first[0]["queue_id"])
assert queued("nobody0@dead.test")[0]["queue_name"] == "hold"
run("postsuper", "-H", first[0]["queue_id"])
run("postsuper", "-d", first[1]["queue_id"])
assert not queued("nobody1@dead.test")

# The server is back. At first it asks for another try, and then takes mail.
silent.close()
server = socket.create_server(("192.0.2.9", 25))
answer = "451 not now"
taken = []


def serve(connection):
    lines = connection.makefile("rb")
    say = lambda text: connection.sendall(text.encode() + b"\r\n")
    say("220 mx.dead.test ESMTP")
    while line := lines.readline():
        word = line.split()[0].upper()
        if word == b"DATA":
            say("354 go on")
            text = b""
            while (line := lines.readline()) != b".\r\n":
                assert line, "the sender went away"
                text += line
            taken.append(text)
            say("250 taken")
        elif word == b"QUIT":
            say("221 bye")
            break
        else:
            say(answer if word == b"RCPT" else "250 mx.dead.test")
    connection.close()


def listen():
    while True:
        threading.Thread(target=serve, args=[server.accept()[0]], daemon=True).start()


threading.Thread(target=listen, daemon=True).start()


def flushed(check):
    """Asks for another try until `check` holds, as one that is under way takes no notice of it."""
    run("postqueue", "-f")
    time.sleep(0.2)
    return check()


def refused():
    waiting = [queued(f"nobody{turn}@dead.test") for turn in (0, 2)]
    return all("not now" in entry["recipients"][0].get("delay_reason", "") for entries in waiting for entry in entries)


until("the refusal", lambda: flushed(refused))
assert not taken
answer = "250 fine"
until("the mail", lambda: flushed(lambda: not queued("nobody0@dead.test") and not queued("nobody2@dead.test")))
assert sorted(email.message_from_bytes(text)["Subject"] for text in taken) == ["waits 0", "waits 2"], len(taken)

# A large message crosses both servers whole.
body = base64.encodebytes(random.Random(1).randbytes(20 << 20)).decode()
start = time.monotonic()
with submit("alice@one.test", limit=60) as client:
    client.send_message(message("alice@one.test", "carol@two.test", "twenty megabytes", body))
text = received("carol@two.test", "twenty megabytes")
print(f"{len(body) >> 20} MiB in {time.monotonic() - start:.1f} s")
assert hashlib.sha256(text.get_content().encode()).digest() == hashlib.sha256(body.encode()).digest()

# A program of the machine leaves mail through the setgid postdrop.
subprocess.run(["runuser", "-u", "nobody", "--", "sendmail", "-f", "nobody@one.test", "alice@one.test"], input="Subject: from some program\n\nHello.\n", text=True, check=True)
received("alice@one.test", "from some program")
until("an empty queue", lambda: not run("postqueue", "-j"))
PY
