import tempfile
import unittest
from pathlib import Path

from nixos.sysctl import compile_sysctl, DIRECTORIES, parse_line


class Sysctl(unittest.TestCase):
    def test_order_and_masks(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            vendor = root / "vendor"
            entries = []
            for index, directory in enumerate([root / d for d in DIRECTORIES] + [vendor]):
                directory.mkdir(parents=True)
                for n in range(index + 1):
                    file = directory / f"0{n}.conf"
                    file.write_text(f"k.{n} = {index}\n")
                    if directory != vendor:
                        entries.append(dict(op="copy", path="/" + str(file.relative_to(root)),
                                            source=str(file)))
            (root / "etc/sysctl.d/00.conf").unlink()
            (root / "etc/sysctl.d/00.conf").symlink_to("/dev/null")
            (vendor / "99-override.conf").write_text("k.1=last\n")
            rules = compile_sysctl(root, vendor, [], "sysctl", entries)["rules"]
            self.assertEqual([(r["key"], r["value"]) for r in rules],
                             [("k/2", "2"), ("k/3", "3"), ("k/4", "4"), ("k/1", "last")])

    def test_normalization_and_reassignment(self):
        options = {}
        for line in (" # comment", " -net.ipv4.conf.enp0s1/5.key= a=b ",
                     "net.ipv4.conf.[!a]*.key=1", "net/ipv4/conf/enp0s1.5/key=a=b",
                     "-net.ipv4.conf.all.key", "net/ipv4/conf//./default/key=9",
                     "/net/ipv4/conf/[!a]*/key=2"):
            parse_line(line, options)
        self.assertEqual(list(options), ["net/ipv4/conf/" + iface + "/key"
                                        for iface in ("enp0s1.5", "all", "default", "[!a]*")])
        first, excluded, _, last = options.values()
        self.assertTrue(first["ignore"])
        self.assertEqual(first["value"], "a=b")
        self.assertIsNone(excluded["value"])
        self.assertEqual(last["value"], "2")
        for bad in ("!kernel.pid_max", "net/../x=0", "=1", "bad\0=1"):
            with self.assertRaises(ValueError):
                parse_line(bad, options)
