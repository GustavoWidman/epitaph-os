# Every service ends and starts again while mail comes in.
export PYTHONPATH=/etc/mail-tests PYTHONDONTWRITEBYTECODE=1 PATH=/run/wrappers/bin:$PATH:/run/current-system/sw/bin
exec python3 - <<'PY'
import subprocess
import threading
from mail import *

ready()
taken, refused, over = [], [], threading.Event()


def send(who):
    """Sends like a server: what was not taken is tried again."""
    number = 0
    while not over.is_set():
        subject = f"restart {who}-{number}."
        while True:
            try:
                with smtp(THIRD, name="mx.third.test") as client:
                    client.send_message(message("dora@third.test", "bob@one.test", subject))
                break
            except (OSError, smtplib.SMTPException) as error:
                assert getattr(error, "smtp_code", 400) < 500, error
                refused.append(repr(error))
                time.sleep(0.1)
        taken.append(subject)
        number += 1


failed = []


def run(who):
    try:
        send(who)
    except BaseException as error:
        failed.append(repr(error))


threads = [threading.Thread(target=run, args=[who]) for who in range(4)]
for thread in threads:
    thread.start()
for command, unit in [("restart", "rspamd"), ("restart", "dovecot"), ("reload", "postfix"), ("restart", "redis-rspamd"), ("restart", "postfix"), ("reload", "dovecot"), ("restart", "adguardhome"), ("reload", "postfix")]:
    before = len(taken)
    start = time.monotonic()
    subprocess.run(["systemctl", command, unit], check=True)
    print(f"{command} {unit}: {time.monotonic() - start:.2f} s")
    until(f"mail after {command} {unit}", lambda: failed or len(taken) >= before + 4, 20)
over.set()
for thread in threads:
    thread.join()
assert not failed, failed
print(f"{len(taken)} taken, {len(refused)} tried again: {sorted(set(refused))[:6]}")

# Postfix asks again every five minutes. The test does not wait for that.
client = imap("bob@one.test")


def all_there():
    subprocess.run(["postqueue", "-f"], check=True)
    time.sleep(0.5)
    return len(found(client, "restart ")) >= len(taken)


until("every message", all_there, 25)
parts = ok(client.fetch(b",".join(found(client, "restart ")), "(BODY.PEEK[HEADER.FIELDS (SUBJECT)])"))
subjects = [part[1].decode().strip().removeprefix("Subject: ") for part in parts if isinstance(part, tuple)]
missing, twice = set(taken) - set(subjects), len(subjects) - len(set(subjects))
# One that was tried again may have been taken without its sender knowing, or
# delivered before the store said so.
print(f"{twice} came twice")
assert not missing, missing
assert twice <= len(refused) + 4, (twice, len(refused))
PY
