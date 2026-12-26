"""Check what run.sh downloads, keeps and starts, with a server that has the
releases and a QEMU that only says how it was started."""

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

from server import Releases

SCRIPT = Path(__file__).with_name("run.sh")
QEMU = """#!/bin/sh
echo "${0##*/}"
for argument; do
    case $argument in *id=disk,*) image=${argument##*file=} ;; esac
    echo "$argument"
done
# QEMU takes two commas for one.
image=$(printf '%s' "$image" | sed 's/,,/,/g')
echo "content $(cat "$image")" || exit 9
exit ${QEMU_STATUS:-0}
"""


class Run(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.cache = self.root / "cache" / "epitaph"
        programs = self.root / "bin"
        programs.mkdir()
        for arch in ("x86_64", "aarch64"):
            qemu = programs / f"qemu-system-{arch}"
            qemu.write_text(QEMU)
            qemu.chmod(0o755)
        self.server = Releases()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.environment = os.environ | {
            "PATH": f"{programs}:{os.environ['PATH']}",
            "XDG_CACHE_HOME": str(self.root / "cache"),
            "EPITAPH_RELEASES": self.server.address,
            "FIRMWARE": "/firmware",
            "TERM": "xterm-256color",
            "no_proxy": "*",
        }

    def release(self, tag, content):
        for arch in ("x86_64", "aarch64"):
            name = f"epitaph-run-{arch}.img.zst"
            packed = subprocess.run(
                ["zstd", "-qc"], input=f"{arch} {content}".encode(), capture_output=True, check=True
            ).stdout
            digest = hashlib.sha256(packed).hexdigest()
            self.server.files[f"/download/{tag}/{name}"] = packed
            self.server.files[f"/download/{tag}/{name}.sha256"] = f"{digest}  {name}\n".encode()
        self.server.latest = tag

    def offline(self):
        self.environment["EPITAPH_RELEASES"] = "http://127.0.0.1:1"

    def start(self, *arguments):
        return subprocess.Popen(
            ["bash", SCRIPT, *arguments],
            env=self.environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

    def run_it(self, *arguments):
        process = self.start(*arguments)
        output, said = process.communicate(timeout=60)
        return process.returncode, output, said

    def kept(self):
        return sorted(file.name for file in self.cache.iterdir())

    def test_downloads_once_and_works_offline(self):
        self.release("v1.9.0", "first")
        status, output, said = self.run_it("x86_64")
        self.assertEqual(status, 0, said)
        self.assertIn("content x86_64 first", output)
        self.assertIn(f"downloading 1.9.0 for x86_64, 0 MiB, to {self.cache}", said)
        self.assertEqual(self.kept(), ["x86_64-v1.9.0.img"])
        self.server.sent.clear()
        self.assertIn("content x86_64 first", self.run_it("x86_64")[1])
        self.assertEqual(self.server.sent, [])
        self.offline()
        status, output, said = self.run_it("x86_64")
        self.assertEqual(status, 0, said)
        self.assertIn("content x86_64 first", output)
        self.assertIn("cannot reach", said)

    def test_a_cache_whose_path_looks_like_a_pattern(self):
        self.release("v1.9.0", "first")
        self.environment["XDG_CACHE_HOME"] = str(self.root / "a [b], *c")
        for _ in range(2):
            status, output, said = self.run_it("x86_64")
            self.assertEqual(status, 0, said)
        kept = [file.name for file in (self.root / "a [b], *c/epitaph").iterdir()]
        self.assertEqual(kept, ["x86_64-v1.9.0.img"])

    def test_offline_without_an_image(self):
        self.offline()
        status, output, said = self.run_it("x86_64")
        self.assertEqual((status, output), (1, ""))
        self.assertIn("no image for x86_64", said)

    def test_a_new_release_takes_the_place_of_the_one_before(self):
        self.release("v1.9.0", "first")
        self.run_it("x86_64")
        self.run_it("aarch64")
        self.release("v1.10.0", "second")
        self.assertIn("content x86_64 second", self.run_it("x86_64")[1])
        self.assertEqual(self.kept(), ["aarch64-v1.9.0.img", "x86_64-v1.10.0.img"])

    def test_a_truncated_download(self):
        self.release("v1.9.0", "first")
        self.server.cuts = True
        status, output, said = self.run_it("x86_64")
        self.assertEqual((status, output, self.kept()), (1, "", []), said)
        self.assertIn("could not download the image of v1.9.0", said)

    def test_a_wrong_checksum(self):
        self.release("v1.9.0", "first")
        self.run_it("x86_64")
        self.release("v1.10.0", "second")
        image = "/download/v1.10.0/epitaph-run-x86_64.img.zst"
        self.server.files[image] = self.server.files[image.replace("1.10", "1.9")]
        status, output, said = self.run_it("x86_64")
        self.assertIn("not what the release's checksum says", said)
        # The one before is still good.
        self.assertEqual((status, self.kept()), (0, ["x86_64-v1.9.0.img"]))
        self.assertIn("content x86_64 first", output)

    def test_a_release_without_an_image(self):
        self.server.latest = "v1.9.0"
        status, output, said = self.run_it("x86_64")
        self.assertEqual((status, output), (1, ""))
        self.assertIn("could not download the image of v1.9.0", said)

    def test_two_starts_at_once(self):
        self.release("v1.9.0", "first")
        # Neither gets its image before both have asked for it.
        self.server.meet = threading.Barrier(2)
        both = [self.start("x86_64"), self.start("x86_64")]
        for process in both:
            output, said = process.communicate(timeout=60)
            self.assertEqual(process.returncode, 0, said)
            self.assertIn("content x86_64 first", output)
        self.assertFalse(self.server.meet.broken)
        self.assertEqual(self.kept(), ["x86_64-v1.9.0.img"])

    def test_the_status_of_qemu_and_the_terminal(self):
        self.release("v1.9.0", "first")
        self.environment["QEMU_STATUS"] = "3"
        status, output, _ = self.run_it("aarch64")
        self.assertEqual(status, 3)
        self.assertTrue(output.startswith("qemu-system-aarch64\n"))
        self.assertIn("kernel-cmdline-extra=TERM=xterm-256color\n", output)
        self.environment["TERM"] = "a,b"
        self.assertIn("kernel-cmdline-extra=\n", self.run_it("aarch64")[1])

    def test_another_architecture(self):
        status, _, said = self.run_it("riscv64")
        self.assertEqual(status, 1)
        self.assertIn("usage: nix run", said)


if __name__ == "__main__":
    unittest.main()
