"""Tests of entries.py on a directory in place of the ESP. `start` below
does to it what systemd-boot does before it starts a kernel."""

import json
import re
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import entries


class Machine(entries.Machine):
    """A machine whose firmware renames entries, unless `renames` is off."""

    renames = True

    def __init__(self, directory):
        root = Path(directory)
        super().__init__(root / "boot", root / "var/lib/epitaph", root)
        for path in [self.entries, root / "boot/EFI", root / "proc/sys/kernel"]:
            path.mkdir(parents=True)
        self.oneshot = None
        self.room = 1 << 30
        self.generations = []

    def set_oneshot(self, entry):
        self.oneshot = entry
        return True

    def free(self):
        return self.room

    def generation(self, name, kernel="kernel", epitaph=True):
        """A system as NixOS installs it, with its entry on the ESP."""
        system = f"/nix/store/{name}"
        directory = self.path(system)
        directory.mkdir(parents=True)
        if epitaph:
            spec = {"options": f"root=/dev/vda2 epitaph.system={system}"}
            for kind, data in [("kernel", kernel), ("loader", "l"), ("initramfs", "i")]:
                (directory / kind).write_text(data)
                spec[kind] = f"{system}/{kind}"
            (directory / "epitaph-boot.json").write_text(json.dumps(spec))
        self.generations.append(system)
        number = len(self.generations)
        (self.entries / f"nixos-{name}.conf").write_text(
            f"title NixOS (Generation {number})\nversion {number}\n"
            f"linux /l\noptions init={system}/init quiet\nsort-key nixos\n"
        )
        return system

    def nixos(self, system):
        """NixOS's installer, which knows nothing of Epitaph."""
        self.config.write_text(f"timeout 5\ndefault nixos-{Path(system).name}.conf\n")

    def switch(self, system):
        self.nixos(system)
        entries.install(self, system)

    def start(self):
        """Starts the machine, and returns what runs then."""
        conf = entries.settings(self)
        chosen, self.oneshot = self.oneshot, None
        if chosen is None and "preferred" in conf:
            paths = entries.named(self, conf["preferred"])
            if paths and entries.tries(paths[0]) != 0:
                chosen = conf["preferred"]
        control = self.path("/proc/sys/kernel/epitaph_trial")
        if chosen is None:
            control.unlink(missing_ok=True)
            return conf["default"]
        [path] = entries.named(self, chosen)
        text = path.read_text()
        # systemd-boot does not count the boots of an entry with `efi`.
        if self.renames and re.search(r"^(linux|uki) ", text, re.M):
            left = max(entries.tries(path) - 1, 0)
            path.rename(self.entries / f"{chosen.removesuffix('.conf')}+{left}-1.conf")
        [options] = [l for l in text.splitlines() if l.startswith("options ")]
        self.path("/proc/cmdline").write_text(options.removeprefix("options "))
        control.write_text("300\n")
        return chosen


class Entries(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.machine = Machine(directory.name)
        self.said = []
        patch = mock.patch.object(entries, "say", self.said.append)
        patch.start()
        self.addCleanup(patch.stop)

    def epitaph(self):
        [entry] = [
            entries.settings(self.machine)["preferred"]
        ]
        return entry

    def proven(self, name="one"):
        """A machine that runs `name` on Epitaph and counts boots."""
        system = self.machine.generation(name)
        self.machine.switch(system)
        self.machine.start()
        entries.confirm(self.machine)
        return system

    def assertNixos(self, started, name):
        self.assertEqual(started, f"nixos-{name}.conf")

    def test_first_boot_proves_the_count(self):
        machine = self.machine
        machine.switch(machine.generation("one"))
        self.assertNotIn("preferred", entries.settings(machine))
        entry = machine.oneshot
        self.assertEqual(machine.start(), entry)
        entries.confirm(machine)
        self.assertEqual(machine.read("counts"), "yes")
        self.assertEqual(entries.settings(machine)["preferred"], entry)
        self.assertEqual(machine.path("/proc/sys/kernel/epitaph_trial").read_text(), "0\n")
        for _ in range(3):
            entries.stop(machine)
            self.assertEqual(machine.start(), entry)
            entries.confirm(machine)

    def test_first_boot_fails(self):
        machine = self.machine
        machine.switch(machine.generation("one"))
        machine.start()
        for _ in range(3):
            self.assertNixos(machine.start(), "one")
        self.assertIsNone(machine.read("counts"))

    def test_firmware_that_does_not_rename(self):
        machine = self.machine
        machine.renames = False
        system = machine.generation("one")
        machine.switch(system)
        machine.start()
        entries.confirm(machine)
        entries.stop(machine)
        self.assertEqual(machine.read("counts"), "no")
        self.assertNotIn("preferred", entries.settings(machine))
        self.assertTrue(any("did not lower" in text for text in self.said))
        self.assertNixos(machine.start(), "one")
        self.said.clear()
        machine.switch(system)
        self.assertTrue(any("NixOS stays the default" in text for text in self.said))
        self.assertIsNone(machine.oneshot)
        self.assertNixos(machine.start(), "one")

    def test_a_failed_boot_stays_on_nixos_until_a_switch(self):
        machine = self.machine
        self.proven()
        two = machine.generation("two")
        machine.switch(two)
        entry = self.epitaph()
        entries.stop(machine)
        self.assertEqual(machine.start(), entry)
        for _ in range(3):
            self.assertNixos(machine.start(), "two")
        machine.switch(two)
        self.assertEqual(machine.start(), entry)

    def test_crashes_in_a_row(self):
        machine = self.machine
        self.proven()
        entry = self.epitaph()
        for _ in range(entries.CRASHES):
            self.assertEqual(machine.start(), entry)
            entries.confirm(machine)
        self.assertNixos(machine.start(), "one")

    def test_a_shutdown_forgives_crashes(self):
        machine = self.machine
        self.proven()
        for _ in range(entries.CRASHES):
            machine.start()
            entries.confirm(machine)
        entries.stop(machine)
        self.assertEqual(machine.start(), self.epitaph())
        self.assertEqual(machine.read("crashes"), "0")

    def test_stop_leaves_another_failed_entry(self):
        machine = self.machine
        self.proven()
        old = self.epitaph()
        machine.switch(machine.generation("two"))
        entries.stop(machine)
        machine.start()
        self.assertNixos(machine.start(), "two")
        machine.oneshot = old
        self.assertEqual(machine.start(), old)
        entries.confirm(machine)
        entries.stop(machine)
        self.assertNixos(machine.start(), "two")

    def test_generations_share_files_and_go(self):
        machine = self.machine
        for name in ["one", "two"]:
            machine.generation(name)
        machine.generation("plain", epitaph=False)
        three = machine.generation("three", kernel="other")
        machine.switch(three)
        self.assertEqual(len(list(machine.entries.glob("epitaph-*"))), 3)
        self.assertEqual(len(list(machine.files.iterdir())), 4)
        (machine.entries / "nixos-three.conf").unlink()
        machine.switch("/nix/store/two")
        self.assertEqual(len(list(machine.entries.glob("epitaph-*"))), 2)
        self.assertEqual(len(list(machine.files.iterdir())), 3)

    def test_no_room(self):
        machine = self.machine
        self.proven()
        machine.room = entries.SLACK
        two = machine.generation("two", kernel="other")
        machine.nixos(two)
        with self.assertRaises(entries.Problem):
            entries.install(machine, two)
        self.assertNixos(machine.start(), "two")
        # An older generation without room does not stop the switch.
        machine.switch("/nix/store/one")
        self.assertEqual(machine.start(), self.epitaph())

    def test_secure_boot(self):
        machine = self.machine
        directory = machine.path("/sys/firmware/efi/efivars")
        directory.mkdir(parents=True)
        (directory / entries.SECURE_BOOT).write_bytes(b"\6\0\0\0\1")
        machine.switch(machine.generation("one"))
        self.assertIsNone(machine.oneshot)
        self.assertNixos(machine.start(), "one")


if __name__ == "__main__":
    unittest.main()
