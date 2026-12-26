# A mailbox with a thousand messages, in two sessions at once.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import poplib
import subprocess
import threading
from mail import *

ready()
USER = "bob@one.test"
watcher, other = imap(USER), imap(USER)


def idle(client):
    """Waits like a mail program for the server to speak first."""
    client.send(b"A999 IDLE\r\n")
    assert client.readline().startswith(b"+"), "the server does not wait"


def idle_end(client):
    client.send(b"DONE\r\n")
    while not (line := client.readline()).startswith(b"A999"):
        pass
    assert line.startswith(b"A999 OK"), line


# Another process delivers. The session has to hear of it by itself.
slowest = 0
for turn in range(5):
    idle(watcher)
    time.sleep(0.2)
    subprocess.run(["doveadm", "save", "-u", USER], input=message("dora@third.test", USER, f"wake {turn}").as_bytes(), check=True)
    start = time.monotonic()
    line = b""
    while b"EXISTS" not in line:
        line = watcher.readline()
    slowest = max(slowest, time.monotonic() - start)
    idle_end(watcher)
print(f"IDLE heard of a delivery after at most {slowest * 1000:.0f} ms")
assert slowest < 1, slowest

COUNT = 1000
ok(other.create("many"))
for number in range(COUNT):
    ok(other.append("many", None, None, message("dora@third.test", USER, f"number {number}", f"This is {number}.\n").as_bytes()))
assert ok(other.select("many"))[0] == b"%d" % COUNT
bodies = [part[1] for part in ok(other.fetch(f"1:{COUNT}", "(BODY.PEEK[TEXT])")) if isinstance(part, tuple)]
assert [body.split()[2] for body in bodies] == [b"%d." % number for number in range(COUNT)], len(bodies)

# Flags reach the other session, and copies are messages of their own.
ok(watcher.select("many"))
ok(other.store("1:10", "+FLAGS", r"(\Flagged)"))
until("flags", lambda: len((ok(watcher.noop()), ok(watcher.search(None, "FLAGGED")))[1][0].split()) == 10)
ok(other.copy("1:500", "INBOX"))
ok(other.select("INBOX"))
assert len(found(other, "number ")) == 500

# Both sessions remove and expunge at once.
ok(other.select("many"))


def remove(client, rest):
    uids = ok(client.uid("SEARCH", None, "ALL"))[0].split()
    for uid in uids[rest::4]:
        ok(client.uid("STORE", uid, "+FLAGS", r"(\Deleted)"))
        if int(uid) % 40 < 4:
            ok(client.expunge())
    ok(client.expunge())


failed = []


def run(client, rest):
    try:
        remove(client, rest)
    except BaseException as error:
        failed.append(error)


threads = [threading.Thread(target=run, args=pair) for pair in [(watcher, 0), (other, 1)]]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
assert not failed, failed
for client in [watcher, other]:
    ok(client.noop())
    assert len(ok(client.search(None, "ALL"))[0].split()) == COUNT // 2
left = ok(imap(USER, "many").search(None, "ALL"))[0].split()
assert len(left) == COUNT // 2, len(left)

# The index of words. The number alone may be part of some identifier.
word = ok(other.search(None, "TEXT", '"number 999"'))[0].split()
assert len(word) == 1 and str(fetch(other, word[0])["Subject"]) == "number 999", word
listed = subprocess.run(["doveadm", "fts", "lookup", "-u", USER, "many", "TEXT", "number 999"], capture_output=True, text=True)
print(listed.stdout.strip() or listed.stderr.strip())

# POP3 sees the same inbox.
pop = poplib.POP3_SSL("localhost", 995, context=tls(), timeout=30)
pop.user(USER)
pop.pass_(password(USER))
assert pop.stat()[0] == len(ok(imap(USER).search(None, "ALL"))[0].split())
pop.quit()
PY
