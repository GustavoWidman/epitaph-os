"""What a reset left of the mail, looked at before the servers start again."""

import glob
import json
import os
import random
import shutil
import subprocess
import time

TAKEN = "/var/lib/mail-taken"
LOOKED = "/var/lib/mail-looked"
STORE = "/var/vmail/one.test/bob/Maildir"
QUEUE = "/var/lib/postfix/queue"
# The longest that a kernel leaves between two ticks, in nanoseconds.
TICK = 10_000_000


def body(subject):
    """Between one line and a thousand of them, the same for each subject."""
    chance = random.Random(subject)
    return "".join(chance.randbytes(36).hex() + "\n" for _ in range(chance.choice([1, 10, 100, 1000])))


def whole(text):
    """The subject of the message, and whether it is what was sent."""
    head, _, rest = text.partition(b"\n\n")
    subject = next((line[9:].decode() for line in head.splitlines() if line.startswith(b"Subject: ")), None)
    return subject, bool(subject) and rest == body(subject).encode()


def look():
    taken = open(TAKEN).read().split("\n")[:-1]
    stored, queued, broken, unfinished = [], [], [], []
    for folder in ["new", "cur"]:
        for path in glob.glob(f"{STORE}/{folder}/*"):
            subject, good = whole(open(path, "rb").read())
            stored.append(subject)
            # Dovecot moves a message there once it has synced it.
            if not good:
                broken.append(f"{path}: {subject}, {os.stat(path).st_size} bytes")
    for folder in ["incoming", "active", "deferred", "hold"]:
        for path, _, names in os.walk(f"{QUEUE}/{folder}"):
            for name in names:
                shown = subprocess.run(["postcat", "-bh", f"{path}/{name}"], capture_output=True)
                subject, good = whole(shown.stdout)
                # Postfix makes a file executable when it has all of the
                # message, then syncs it and answers. It never delivers one
                # that is not.
                if good and os.stat(f"{path}/{name}").st_mode & 0o100:
                    queued.append(subject)
                else:
                    # Nobody was told of it, unless it is missing below.
                    unfinished.append(f"{folder}/{name}: {subject}, {os.stat(f'{path}/{name}').st_size} bytes")
    there = set(stored) | set(queued)
    # A name and the time of its directory change at once. A program that
    # looks at the time alone would never see a name that is younger. Dovecot
    # keeps it and changes nothing else of a file there. The file may get its
    # time last, and an exact one where the directory has that of the last tick.
    times, unseen = {}, []
    for folder in ["new", "cur"]:
        now = os.stat(f"{STORE}/{folder}")
        files = {name: os.stat(f"{STORE}/{folder}/{name}").st_ctime_ns for name in os.listdir(f"{STORE}/{folder}")}
        times[folder] = {"mtime": now.st_mtime_ns, "ctime": now.st_ctime_ns, "newest": max(files.values(), default=0)}
        unseen += [f"{folder}/{name}: {changed}, {times[folder]}" for name, changed in files.items() if changed > now.st_mtime_ns + TICK]
    locks = [path for path in glob.glob("/var/vmail/**/*.lock", recursive=True)]
    report = {
        "taken": len(taken),
        "stored": len(stored),
        "queued": len(queued),
        "missing": [subject for subject in taken if subject not in there],
        "broken": broken,
        "unfinished": unfinished,
        "unseen": unseen,
        "times": times,
        "locks": [f"{path}: {time.time() - os.stat(path).st_mtime:.0f} s old, {open(path, 'rb').read()!r}" for path in locks],
        "all": sorted(there - {None}),
    }
    with open(LOOKED, "w") as file:
        json.dump(report, file)
    # Dovecot does not sync its indexes, may end over what is left of them, and
    # waits minutes for a lock that is nobody's any more. An administrator
    # has it make new ones. The list of numbers goes with them: a message that
    # has one below those of a new index counts as deleted.
    for path in locks + [path for name in ["dovecot.index*", "dovecot-uidlist"] for path in glob.glob(f"/var/vmail/**/{name}", recursive=True)]:
        os.remove(path)
    for path in glob.glob("/var/vmail/**/fts-flatcurve", recursive=True):
        shutil.rmtree(path)


if __name__ == "__main__":
    look()
