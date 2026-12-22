"""Run with python3 -m unittest discover tests/nixos from the repository root."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from nixos.tmpfiles import compile_rules, DIRECTORIES


class Tmpfiles(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        self.vendor = self.root / "vendor"
        self.dirs = [self.root / name for name in DIRECTORIES] + [self.vendor]
        for directory in self.dirs:
            directory.mkdir(parents=True)
        (self.root / "etc/os-release").write_text('ID=nixos\nVERSION_ID="27.05"\n')

    def compile(self, runtime=(), mounts=(), **options):
        return compile_rules(self.root, self.vendor, runtime, "arm64", {"alice": 70}, {"staff": 80}, mounts, **options)

    def test_later_mount(self):
        for line in ("d /srv", "f /srv/data", "z /srv/*", "r /srv/id-?", "Z /srv/[ab]/*", "d %S/private"):
            with self.subTest(line=line):
                (self.vendor / "data.conf").write_text("# state\n" + line)
                mount = "/var/lib" if "%S" in line else "/srv"
                with self.assertRaisesRegex(ValueError, rf"data.conf:2: .*mount {mount}\..*runtimeTmpfiles"):
                    self.compile(mounts=[mount])
                self.assertEqual(self.compile(["data.conf"], [mount]), {"items": [], "residual": True})

    def test_mount_boundaries(self):
        (self.vendor / "data.conf").write_text("d /srv-backup\nz /srv/*/files\nd /srv\n")
        rules = self.compile(mounts=["/srv/data", "/sr"])["items"]
        self.assertEqual([r["path"] for r in rules], ["/srv", "/srv-backup", "/srv/*/files"])

    def test_precedence(self):
        for i, directory in enumerate(self.dirs):
            for j in range(i + 1):
                (directory / f"{j}.conf").write_text(f"d /{j}/from-{i}\n")
        (self.vendor / "masked.conf").write_text("d /masked")
        (self.dirs[0] / "masked.conf").symlink_to("/dev/null")
        rules = self.compile()["items"]
        self.assertEqual([r["path"] for r in rules], [f"/{i}/from-{i}" for i in range(5)])

    def test_order_and_fields(self):
        (self.vendor / "a.conf").write_text(r"""
z /run/state 0700
'f+!' '%t/state/a b' :0600 alice :staff - %a %o %w %m %%H\n\xC3\xA9
d-= /run/state 0711 - - 10d
X /tmp/private-%b
""")
        (self.dirs[0] / "b.conf").write_text("d /run/state 0777")
        parent, child, adjust = self.compile()["items"]
        self.assertTrue(parent["may_fail"] and parent["replace"])
        self.assertEqual(parent["mode"]["bits"], 0o711)
        self.assertEqual(child["path"], "/run/state/a b")
        self.assertEqual(child["argument"], "arm64 nixos 27.05 %m %%H\né")
        self.assertEqual(child["user"], {"if_new": False, "name": "70"})
        self.assertEqual(child["group"], {"if_new": True, "name": "80"})
        self.assertTrue(child["mode"]["if_new"] and child["force"])
        self.assertEqual(adjust["kind"], "Adjust")

    def test_exclusions(self):
        config = self.vendor / "tmp.conf"
        exclusions = [{"kind": "Exclude", "path": "/tmp/keep-*"}, {"kind": "ExcludeAlone", "path": "/tmp/private-%b"}]
        for line in ("D! /tmp 1777 root root", "R! /tmp/*"):
            with self.subTest(line=line):
                config.write_text(f"x /tmp/keep-*\n{line}\nX /tmp/private-%b - - - 1d\n")
                remover, *rest = self.compile()["items"]
                self.assertIn(remover["kind"], ("EmptiedDirectory", "RemoveTree"))
                self.assertEqual(rest, exclusions)
        # Nothing is removed below what the other rules name.
        config.write_text("x /tmp/keep-*\nd /tmp\nr /tmp/lock")
        self.assertEqual([r["path"] for r in self.compile()["items"]], ["/tmp", "/tmp/lock"])

    def test_reject_or_defer_whole_file(self):
        for line in ("k /x", "f~ /x", "d /x 0755 65535", "a /x - - - - u:missing:r", "d /%P", "d /../etc", "b /x"):
            with self.subTest(line=line):
                (self.vendor / "bad.conf").write_text("d /ok\n" + line)
                with self.assertRaisesRegex(ValueError, "bad.conf:2:"):
                    self.compile()
                self.assertEqual(self.compile(["bad.conf"]), {"items": [], "residual": True})

    def test_unknown_account(self):
        config = self.vendor / "data.conf"
        config.write_text("d /a 0700 alice missing\nd /b 0700 :other staff\nz /c - other\n")
        a, b, c = self.compile()["items"]
        self.assertEqual((a["user"]["name"], a["group"]["name"]), ("70", "missing"))
        self.assertEqual((b["user"], b["group"]["name"]), ({"if_new": True, "name": "other"}, "80"))
        self.assertEqual(c["user"]["name"], "other")
        with self.assertRaisesRegex(ValueError, "data.conf:1: unknown group 'missing'"):
            self.compile(strict=True)
        # Whether the line counts decides who makes the path.
        for lines in ("d /a - missing\nd /a", "d /a\nd /a - missing", "c /dev/a - missing - - 1:3"):
            with self.subTest(lines=lines):
                config.write_text(lines)
                with self.assertRaisesRegex(ValueError, "data.conf:"):
                    self.compile()
        # Lines that make nothing do not compete for a path.
        config.write_text("z /a - missing\nd /a\nz /a 0700")
        self.assertEqual(len(self.compile()["items"]), 3)
