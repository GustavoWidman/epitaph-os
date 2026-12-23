#!/usr/bin/env python3
"""outside.py COMMAND...: runs COMMAND with the clients and the origin of
apps::bench_proxy on this machine, at the other side of the proxy's network card.

Run it as root of a user and network namespace of its own:

    unshare -rn userspace/tests/apps/lib/outside.py cargo xtask bench apps::bench_proxy --cpus 1

It makes the tap device that EPITAPH_TAP names for xtask, serves the origin on
it, and runs h2load whenever the guest asks: a connection that sends a line of
options gets what h2load says."""

import os
import socketserver
import subprocess
import sys
from pathlib import Path

HERE = "10.9.0.1"
TAP = "tap0"
TESTS = Path(__file__).resolve().parents[2]
TARGET = f"{os.uname().machine}-unknown-linux-musl"


class Load(socketserver.StreamRequestHandler):
    def handle(self):
        options = self.rfile.readline().decode().split()
        command = ["h2load", "-t", os.environ.get("LOAD_THREADS", "2"), *options]
        self.wfile.write(subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout)


def main():
    for command in (
        "link set lo up",
        f"tuntap add {TAP} mode tap",
        f"addr add {HERE}/24 dev {TAP}",
        f"link set {TAP} up",
    ):
        subprocess.run(["ip", *command.split()], check=True)
    build = ["cargo", "build", "--release", "--locked", "--target", TARGET, "--bin", "origin"]
    subprocess.run(build, cwd=TESTS, check=True)
    origin = TESTS / "target" / TARGET / "release" / "origin"
    threads = os.environ.get("ORIGIN_THREADS", "2")
    with (
        subprocess.Popen([origin, f"{HERE}:9000", threads]) as serving,
        socketserver.ThreadingTCPServer((HERE, 9999), Load) as server,
        subprocess.Popen(sys.argv[1:], env=os.environ | {"EPITAPH_TAP": TAP}) as measured,
    ):
        server.timeout = 0.5
        while measured.poll() is None:
            server.handle_request()
        serving.kill()
    sys.exit(measured.returncode)


main()
