#!/usr/bin/env python3
"""boot.py DIRECTORY ARCH: has `nix run` download the image for ARCH that is
in DIRECTORY from a server on this machine and start it, and uses it at a
terminal as a person does. Nothing in the machine asks a host other than this
one."""

import atexit
import base64
import hashlib
import os
from pathlib import Path
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import time

from server import Releases

ROOT = Path(__file__).resolve().parents[2]
ROWS, COLUMNS = 31, 97
PROMPT = re.compile(rb"epitaph\x1b\[0m:[^#]*# ")
# The kernel's first line. QEMU has the terminal by then.
KERNEL = re.compile(rb"Epitaph kernel entered")
# An emulated machine starts in less than a minute on a quiet host.
LIMIT = 300
BUILD = """nix build --offline --no-link --print-out-paths --expr 'derivation {
  name = "built"; system = "ARCH-linux"; builder = "/nix/profile/bin/bash";
  args = [ "-c" "echo built $((6 * 7)) > $out" ];
}'""".replace("\n", "")


class Terminal:
    """A program that runs on a terminal of its own."""

    def __init__(self, command, environment):
        self.text = b""
        self.terminal, self.slave = os.openpty()
        termios.tcsetwinsize(self.slave, (ROWS, COLUMNS))
        self.settings = termios.tcgetattr(self.terminal)
        self.process = subprocess.Popen(
            command,
            cwd=ROOT,
            env=environment,
            stdin=self.slave,
            stdout=self.slave,
            stderr=self.slave,
            start_new_session=True,
        )
        atexit.register(self.stop)

    def stop(self):
        """Leaves nothing behind that still runs."""
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)

    def read(self, end):
        """More of what the program writes, nothing once it is gone."""
        while not select.select([self.terminal], [], [], 0.2)[0]:
            if self.process.poll() is not None:
                return b""
            if time.monotonic() > end:
                raise SystemExit(f"\nnothing came for too long after {self.text[-2000:]!r}")
        data = os.read(self.terminal, 1 << 16)
        os.write(1, data)
        return data

    def until(self, pattern):
        """What comes before the next match of `pattern`."""
        end = time.monotonic() + LIMIT
        while not (match := pattern.search(self.text)):
            data = self.read(end)
            if not data:
                raise SystemExit("\nthe machine is gone")
            self.text += data
        before, self.text = self.text[: match.start()], self.text[match.end() :]
        return before.decode(errors="replace").replace("\r", "")

    def type(self, text):
        os.write(self.terminal, text)

    def run(self, command):
        self.type(command.encode() + b"\n")
        return self.until(PROMPT)

    def raw(self):
        """Whether each key goes to the program at once."""
        return not termios.tcgetattr(self.terminal)[3] & termios.ICANON

    def ends(self, status):
        """Waits for the end, which is to leave the terminal as it was."""
        end = time.monotonic() + LIMIT
        while self.read(end):
            pass
        ended = self.process.wait(LIMIT)
        if ended != status:
            raise SystemExit(f"\nit ended with {ended}, not {status}")
        if termios.tcgetattr(self.terminal) != self.settings:
            raise SystemExit("\nthe terminal has other settings than before")
        os.close(self.slave)
        os.close(self.terminal)


def expect(what, text):
    if what not in text:
        raise SystemExit(f"\nexpected {what!r} in {text!r}")


def use(console, arch, server):
    """What a person does at the prompt."""
    expect(arch, console.run("uname -m"))
    expect(f"{ROWS} {COLUMNS}\nxterm-256color", console.run("stty size; echo $TERM"))
    expect("built 42\n", console.run(f"cat $({BUILD.replace('ARCH', arch)})"))
    # QEMU's network has this machine at 10.0.2.2.
    content = os.urandom(1 << 20)
    server.files["/file"] = content
    digest = base64.b64encode(hashlib.sha256(content).digest()).decode()
    fetched = console.run(
        f"nix store prefetch-file --json http://10.0.2.2:{server.server_port}/file"
    )
    expect(f"sha256-{digest}", fetched)
    # Ctrl-C ends the program in the machine and not the machine.
    console.type(b"sleep 1000\n")
    console.until(re.compile(rb"sleep 1000\r*\n"))
    time.sleep(1)
    console.type(b"\x03")
    console.until(PROMPT)


def main(directory, arch):
    server = Releases()
    server.latest = "v0.0.0"
    for name in (f"epitaph-run-{arch}.img.zst", f"epitaph-run-{arch}.img.zst.sha256"):
        server.files[f"/download/v0.0.0/{name}"] = Path(directory, name).read_bytes()
    with tempfile.TemporaryDirectory() as cache:
        environment = os.environ | {
            "XDG_CACHE_HOME": cache,
            "EPITAPH_RELEASES": server.address,
            "TERM": "xterm-256color",
        }

        def start():
            return Terminal(["nix", "run", ".", "--", arch], environment)

        begun = time.monotonic()
        console = start()
        console.until(PROMPT)
        prompt = time.monotonic() - begun
        use(console, arch, server)
        console.type(b"exit\n")
        console.ends(0)

        # QEMU's own key, and a QEMU that has no time to clean up.
        console = start()
        console.until(KERNEL)
        if not console.raw():
            raise SystemExit("\nQEMU left the terminal alone, so its settings prove nothing")
        console.type(b"\x01x")
        console.ends(0)
        console = start()
        console.until(KERNEL)
        subprocess.run(["pkill", "-KILL", "-P", str(console.process.pid), "qemu"], check=True)
        console.ends(128 + signal.SIGKILL)
    images = [path for path in server.sent if path.endswith(".zst")]
    if len(images) != 1:
        raise SystemExit(f"\nit downloaded {images}")
    took = time.monotonic() - begun
    print(f"\nthe first prompt came after {prompt:.1f} s, and all of it took {took:.1f} s")


if __name__ == "__main__":
    main(*sys.argv[1:])
