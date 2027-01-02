"""Capture fixed-size Linux console sessions. See README.md for dependencies."""
import os
from pathlib import Path
import pty
import select
import tempfile
import termios

import pyte


def record(argv, keys):
    with tempfile.TemporaryDirectory() as home:
        Path(home, "lines").write_text("".join(f"line {i:02d} of 50\n" for i in range(1, 51)))
        config = Path(home, ".config", "htop")
        config.mkdir(parents=True)
        (config / "htoprc").write_text(
            "fields=0 2\nheader_layout=one_100\n"
            "column_meters_0=Blank\ncolumn_meter_modes_0=2\n"
        )
        child, fd = pty.fork()
        if child == 0:
            os.chdir(home)
            termios.tcsetwinsize(0, (16, 64))
            os.execvpe(argv[0], argv, dict(TERM="linux", HOME=home, LANG="C",
                                           TERMINFO=os.environ["TERMINFO"], PATH=os.environ["PATH"]))
        data = bytearray()
        try:
            for key in [b"", *keys]:
                os.write(fd, key)
                if not select.select([fd], [], [], 3)[0]:
                    raise RuntimeError("no terminal output")
                while True:
                    chunk = os.read(fd, 16384)
                    if not chunk:
                        raise RuntimeError("program exited")
                    data.extend(chunk)
                    if not select.select([fd], [], [], 0.15)[0]:
                        break
        finally:
            os.close(fd)
            os.waitpid(child, 0)
    screen = pyte.Screen(64, 16)
    pyte.ByteStream(screen).feed(bytes(data))
    Path(argv[0] + ".vt").write_bytes(data)
    Path(argv[0] + ".txt").write_text("\n".join(line.rstrip() for line in screen.display).rstrip() + "\n")


record(["vim", "-Nu", "NONE", "-i", "NONE", "-n", "lines"], [b"5Gdd", b"ihello \x1b", b"j"])
record(["less", "-N", "lines"], [b" ", b"jj"])
record(["htop", "-d", "100", "-p", "1"], [b"/", b"needle"])
