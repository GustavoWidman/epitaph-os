"""Use Linux store objects, even when the builder can't run them."""

import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from nixos import prefetch

NFT = Path(os.environ.get("PREFETCH_NFT", "/")).resolve(strict=True)
SYSCTL = Path(os.environ.get("PREFETCH_SYSCTL", "/")).resolve(strict=True)


class Plan(unittest.TestCase):
    @unittest.skipUnless(NFT.is_file() and SYSCTL.is_file(), "needs Linux store fixtures")
    def test_store_closure(self):
        for path in (NFT, SYSCTL):
            loads, interpreter, needed, _, runpath = prefetch.inspect(path)
            files = dict(prefetch.closure(path))
            self.assertTrue(interpreter.name.startswith("ld-linux-"))
            self.assertIn(interpreter, files)
            self.assertIn("libc.so.6", needed)
            self.assertIn(prefetch.resolve("libc.so.6", runpath), files)
            self.assertEqual(files[path], loads)
        self.assertTrue(any(p.name.startswith("libnftables.so.") for p, _ in prefetch.closure(NFT)))
        self.assertTrue(any(p.name.startswith("libsystemd-shared-") for p, _ in prefetch.closure(SYSCTL)))

    def test_missing_library(self):
        self.assertIsNone(prefetch.resolve("missing-library.so", [NFT.parent]))
        elf = ([(0, 10)], None, ["missing-library.so"], [], [NFT.parent])
        with patch("nixos.prefetch.inspect", return_value=elf):
            self.assertEqual(list(prefetch.closure(NFT)), [(NFT, [(0, 10)])])

    @unittest.skipUnless(NFT.is_file() and SYSCTL.is_file(), "needs Linux store fixtures")
    def test_ranges(self):
        # Independently read the ELF64 program headers. Ignore section
        # headers, alignment gaps and the in-memory zero fill.
        for path in (NFT, SYSCTL):
            data = path.read_bytes()
            start, = struct.unpack_from("<Q", data, 32)
            size, count = struct.unpack_from("<HH", data, 54)
            expected = []
            for index in range(count):
                kind, _, offset, _, _, length = struct.unpack_from("<IIQQQQ", data, start + size * index)
                if kind == 1 and length:
                    expected.append((offset, length))
            self.assertEqual(prefetch.inspect(path)[0], expected)
            self.assertLess(sum(length for _, length in expected), len(data))

    def test_rpath_inheritance(self):
        app, direct, indirect = map(Path, ("app", "a/libdirect", "a/libindirect"))
        for runpath in (None, [Path("a")]):
            objects = {
                app: ([(0, 1)], None, ["libdirect"], [Path("a")], runpath),
                direct: ([(0, 2)], None, ["libindirect"], [], None),
                indirect: ([(0, 3)], None, [], [], None),
            }
            with patch("nixos.prefetch.inspect", objects.get), patch(
                "nixos.prefetch.store_file", lambda p: p if p in objects else None
            ):
                files = dict(prefetch.closure(app))
            self.assertIn(direct, files)
            self.assertEqual(indirect in files, runpath is None)

    @unittest.skipUnless(SYSCTL.is_file(), "needs Linux store fixture")
    def test_compiled_sysctl(self):
        tree = {
            "default.target": "Wants=systemd-sysctl.service",
            "systemd-sysctl.service": f"ExecStart={SYSCTL}",
        }
        plan = {"tmpfiles": {"residual": False}, "sysctl": None}
        with TemporaryDirectory() as directory:
            system = Path(directory)
            (system / "epitaph-units").write_text(json.dumps([1, None, tree]))
            self.assertEqual(list(prefetch.unit_programs(system, plan, "narrow")), [SYSCTL])
            plan["sysctl"] = {}
            self.assertEqual(list(prefetch.unit_programs(system, plan, "narrow")), [])

    @unittest.skipUnless(NFT.is_file() and SYSCTL.is_file(), "needs Linux store fixtures")
    def test_service_program(self):
        script = "ExecStart=/nix/store/script/bin/first-start"
        unit = f"After=basic.target\n{script}"
        steps = [["when", [["test", "-e", "/etc/rules"]], [["run", str(NFT), ["nft"]]], []],
                 ["echo", "started"], ["exec", str(SYSCTL), ["sysctl"]]]
        tree = {
            "default.target": "Wants=first.service second.service",
            "first.service": unit,
            "second.service": f"After=first.service\nExecStart={NFT}",
            ".epitaph-programs": {"first.service": {"2.json": json.dumps([1, unit, 2, {}, steps])}},
        }
        plan = {"tmpfiles": {"residual": False}, "sysctl": None}
        with TemporaryDirectory() as directory:
            system = Path(directory)
            (system / "epitaph-units").write_text(json.dumps([1, None, tree]))
            # What the script always runs has the place of its unit, and
            # what it may run comes after the commands of all units.
            self.assertEqual(list(prefetch.unit_programs(system, plan, "narrow")), [SYSCTL, NFT, NFT])

    def test_order(self):
        tree = {
            "default.target": ["multi-user.target", ""],
            "multi-user.target": "Wants=second.service",
            "multi-user.target.requires": {"first.service": ""},
            "first.service": "Before=second.service",
            "second.service": "After=unrelated.service\nExecStart=/old",
            "second.service.d": {"extra.conf": "ExecStart=\nExecStart=/new"},
            "unrelated.service": "",
        }
        jobs = dict(prefetch.order(tree, "narrow"))
        self.assertNotIn("unrelated.service", jobs)
        self.assertLess(list(jobs).index("first.service"), list(jobs).index("second.service"))
        self.assertLess(list(jobs).index("second.service"), list(jobs).index("multi-user.target"))
        self.assertEqual(jobs["second.service"]["ExecStart"], ["/new"])


if __name__ == "__main__":
    unittest.main()
