# How many messages a second come from port 25 into a maildir, and how long a
# program takes to read a thousand of them.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import threading
from mail import *

ready()
CONNECTIONS, EACH = 16, 100
client = imap("bob@one.test")
ok(client.create("Bench"))
text = ("x" * 70 + "\n") * 50
failed = []


def here():
    ok(client.noop())
    return len(ok(client.search(None, "ALL"))[0].split())


def send(who, count=EACH):
    # To the first server, which has a Unix socket to its filter. Over TCP each
    # message waits some 40 ms more, which hides everything else.
    try:
        with smtp(THIRD, name="mx.third.test") as sender:
            for number in range(count):
                sender.send_message(message("dora@third.test", "bob@one.test", f"bench {who}-{number}.", text))
    except BaseException as error:
        failed.append(repr(error))


results_ = {}
# The filter asks for names that nobody has when it sees the first message.
before = here()
send("first", 1)
assert not failed, failed
until("the first", lambda: here() > before)
before = here()
start = time.monotonic()
threads = [threading.Thread(target=send, args=[who]) for who in range(CONNECTIONS)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
assert not failed, failed
results_["mail_taken"] = f"{CONNECTIONS * EACH / (time.monotonic() - start):.0f} messages/s"
until("all of them", lambda: here() - before >= CONNECTIONS * EACH, 40)
results_["mail_delivered"] = f"{CONNECTIONS * EACH / (time.monotonic() - start):.0f} messages/s"

letter = message("dora@third.test", "bob@one.test", "bench", text).as_bytes()
start = time.monotonic()
for _ in range(1000):
    ok(client.append("Bench", None, None, letter))
results_["imap_append_1000"] = f"{(time.monotonic() - start) * 1000:.0f} ms"
ok(client.select("Bench"))
times = []
for _ in range(5):
    start = time.monotonic()
    parts = ok(client.fetch("1:*", "(FLAGS BODY.PEEK[])"))
    times.append(time.monotonic() - start)
    assert sum(isinstance(part, tuple) for part in parts) == 1000
results_["imap_fetch_1000"] = f"{sorted(times)[2] * 1000:.0f} ms"
ok(client.select("INBOX"))
ok(client.delete("Bench"))
with open("/dev/console", "w") as console:
    for name, value in results_.items():
        print(f"bench {name} {value}", file=console)
PY
