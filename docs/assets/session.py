#!/usr/bin/env python3
"""Records docs/assets/session.gif: a session on the console of `cargo xtask run`.

It runs the command in a terminal, types the lines of SESSION as soon as the
prompt before each is there, and keeps what comes out with the time it came.
Nothing is sped up. What comes before Epitaph's loader is cut, the build and
the firmware, and the readme says so below the picture. `agg` of asciinema makes the picture.
docs/testing.md has the command.
"""
import codecs
import fcntl
import json
import os
import pathlib
import pty
import re
import select
import struct
import subprocess
import sys
import termios
import time

COLUMNS, ROWS = 100, 28
MACHINE = "cargo xtask run aarch64 --net --release --nixos docs/assets/session.nix"
PROMPT = r"@epitaph:~\]# $"
SESSION = [
    (r"\$ $", MACHINE),
    (PROMPT, "uname -srm"),
    (PROMPT, "fastfetch"),
    (PROMPT, "podman run --rm docker.io/library/alpine cat /etc/os-release"),
    (PROMPT, "poweroff"),
]
KEY = 0.03  # seconds from one key to the next
READ = 1.5  # seconds to look at an answer before the next line
# What Epitaph says first, after the output of the build and of the firmware.
STARTED = "Epitaph loader hello"
ROOT = pathlib.Path(__file__).resolve().parents[2]


def record():
    child, fd = pty.fork()
    if child == 0:
        os.chdir(ROOT)
        os.environ.update(PS1="$ ", TERM="xterm-256color")
        os.execvp("bash", ["bash", "--norc", "--noprofile"])
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", ROWS, COLUMNS, 0, 0))
    # A read may end in the middle of a character.
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    start, events, seen = time.monotonic(), [], ""

    def listen(seconds):
        nonlocal seen
        if not select.select([fd], [], [], max(seconds, 0))[0]:
            return
        text = decoder.decode(os.read(fd, 65536))
        events.append((time.monotonic() - start, text))
        seen += text

    def wait(seconds):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            listen(end - time.monotonic())

    def expect(prompt):
        nonlocal seen
        end = time.monotonic() + 1800
        while not re.search(prompt, re.sub(r"\x1b\[[0-9;?]*[a-zA-Z]", "", seen)):
            if time.monotonic() > end:
                sys.exit(f"no {prompt!r} came after:\n{seen}")
            listen(1)
        seen = ""

    for prompt, line in SESSION:
        expect(prompt)
        wait(READ)
        for key in line:
            os.write(fd, key.encode())
            wait(KEY)
        os.write(fd, b"\r")
    expect(r"\$ $")
    os.close(fd)
    os.waitpid(child, 0)
    return events


def without_build(events):
    """The events with nothing between the command and the start of the machine."""
    whole = "".join(text for _, text in events)
    typed, started = whole.index("\n") + 1, whole.index(STARTED)
    kept, gap, offset = [], 0, 0
    for at, text in events:
        before, after = text[:max(typed - offset, 0)], text[max(started - offset, 0):]
        offset += len(text)
        if before:
            kept.append((at, before))
        if after:
            gap = gap or at - kept[-1][0] - KEY
            kept.append((at - gap, after))
    return kept


def write(cast, events):
    header = {"version": 2, "width": COLUMNS, "height": ROWS}
    lines = [json.dumps(header)] + [json.dumps([round(at, 6), "o", text]) for at, text in events]
    cast.write_text("\n".join(lines) + "\n")


def main():
    out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs/assets/session.gif"
    events = record()
    # The recording as it came, to look at if the cut finds no machine in it.
    write(out.with_suffix(".whole.cast"), events)
    cast = out.with_suffix(".cast")
    write(cast, without_build(events))
    subprocess.run(["agg", "--theme", "github-dark", "--last-frame-duration", "3", str(cast), str(out)], check=True)


main()
