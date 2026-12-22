"""Tests of entries.py on a directory in place of the ESP. `start` below
does to it what systemd-boot does before it starts a kernel."""

import itertools
import json
import os
import re
import shutil
import stat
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

    def first(self, entry):
        """The file that systemd-boot takes for an entry, if one has a kernel."""
        def order(path):
            left, taken = entries.count(path)
            return left == 0, -left, taken

        files = [p for p in entries.named(self, entry) if "\nlinux " in p.read_text()]
        return min(files, key=order, default=None)

    def start(self):
        """Starts the machine, and returns what runs then."""
        conf = entries.settings(self)
        chosen, self.oneshot = self.oneshot, None
        path = chosen and self.first(chosen)
        if not path and "preferred" in conf:
            chosen = conf["preferred"]
            path = self.first(chosen)
            if path and entries.tries(path) == 0:
                path = None
        control = self.path("/proc/sys/kernel/epitaph_trial")
        if not path:
            control.unlink(missing_ok=True)
            return conf["default"]
        text = path.read_text()
        # systemd-boot does not count the boots of an entry with `efi`.
        if self.renames and re.search(r"^(linux|uki) ", text, re.M):
            left, taken = entries.count(path)
            suffix = f"+{max(left - 1, 0)}-{taken + 1}.conf"
            new = self.entries / f"{chosen.removesuffix('.conf')}{suffix}"
            # The firmware refuses a name that is taken, and systemd-boot goes
            # on without the new one.
            if not new.exists():
                path.rename(new)
        [options] = [l for l in text.splitlines() if l.startswith("options ")]
        self.path("/proc/cmdline").write_text(options.removeprefix("options "))
        control.write_text("300\n")
        return chosen


class PowerCut(BaseException):
    pass


class Power:
    """Has the power go at the write to the ESP with the number `at`. A new
    file has no contents until its sync. A rename writes the new name and then
    removes the old one, and what it replaces is gone by then."""

    def __init__(self, at):
        self.left = at

    def write(self):
        if self.left == 0:
            raise PowerCut
        self.left -= 1

    def __enter__(self):
        fsync, unlink = os.fsync, Path.unlink

        def synced(fd):
            try:
                self.write()
            except PowerCut:
                if stat.S_ISREG(os.fstat(fd).st_mode):
                    os.ftruncate(fd, 0)
                raise
            fsync(fd)

        def renamed(old, new):
            self.write()
            shutil.copyfile(old, new)
            self.write()
            unlink(Path(old))

        def unlinked(path, missing_ok=False):
            self.write()
            unlink(path, missing_ok=missing_ok)

        self.patches = [
            mock.patch.object(os, "fsync", synced),
            mock.patch.object(os, "rename", renamed),
            mock.patch.object(Path, "unlink", unlinked),
        ]
        for patch in self.patches:
            patch.start()

    def __exit__(self, kind, *_):
        for patch in self.patches:
            patch.stop()
        return kind is PowerCut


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

    def cuts(self, prepare, act):
        """Has the power go at each write of `act` in turn. No more than one
        boot of Epitaph may fail then before NixOS starts, for good."""
        for at in itertools.count():
            with tempfile.TemporaryDirectory() as directory:
                self.machine = machine = Machine(directory)
                prepare(machine)
                power = Power(at)
                ended = False
                with power:
                    act(machine)
                    ended = True
                files = sorted(path.name for path in machine.entries.iterdir())
                machine.start()
                for _ in range(3):
                    with self.subTest(at=at, files=files):
                        self.assertTrue(machine.start().startswith("nixos-"))
                if ended:
                    # It has several writes, and all of them had their turn.
                    self.assertGreater(at, 2)
                    return

    def test_power_goes_at_the_confirmation(self):
        def prepare(machine):
            self.proven()
            entries.stop(machine)
            machine.start()

        self.cuts(prepare, entries.confirm)

    def test_power_goes_at_the_shutdown(self):
        def prepare(machine):
            self.proven()
            for _ in range(entries.CRASHES):
                machine.start()
                entries.confirm(machine)

        self.cuts(prepare, entries.stop)

    def test_power_goes_at_the_first_confirmation(self):
        def prepare(machine):
            machine.switch(machine.generation("one"))
            machine.start()

        self.cuts(prepare, entries.confirm)

    def test_power_goes_at_a_switch(self):
        def again(machine):
            self.proven()
            machine.start()
            machine.start()

        self.cuts(again, lambda machine: machine.switch("/nix/store/one"))

        def another(machine):
            self.proven()
            machine.generation("two")

        self.cuts(another, lambda machine: machine.switch("/nix/store/two"))

    def test_what_a_cut_left_is_put_right(self):
        machine = self.machine
        self.proven()
        entry = self.epitaph()
        [path] = entries.named(machine, entry)
        text = path.read_bytes()
        stem = entry.removesuffix(".conf")
        for files in [
            {"+0-1": text, "+1": text},
            {"+0-1": text, "+1-1": b""},
            {"+0-1": b"", "+1-1": text},
            {"+0-2": text, "+1-1": text},
            {"+0-1": text[:-9], "+1-1": text},
        ]:
            with self.subTest(files=list(files)):
                for old in entries.named(machine, entry):
                    old.unlink()
                for suffix, data in files.items():
                    (machine.entries / f"{stem}{suffix}.conf").write_bytes(data)
                entries.stop(machine)
                [path] = entries.named(machine, entry)
                self.assertEqual(path.read_bytes(), text)
                self.assertEqual(machine.start(), entry)
                self.assertNixos(machine.start(), "one")

    def test_a_damaged_entry_is_written_again(self):
        machine = self.machine
        system = self.proven()
        entry = self.epitaph()
        for path in entries.named(machine, entry):
            path.write_bytes(path.read_bytes()[:40])
        with self.assertRaises(entries.Problem):
            entries.stop(machine)
        self.assertNixos(machine.start(), "one")
        machine.switch(system)
        self.assertEqual(machine.start(), entry)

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

    def test_the_entry_of_the_running_system_goes(self):
        machine = self.machine
        self.proven()
        old = self.epitaph()
        (machine.entries / "nixos-one.conf").unlink()
        machine.switch(machine.generation("two"))
        self.assertEqual(entries.named(machine, old), [])
        # The switch restarts the unit, and later the machine shuts down.
        entries.stop(machine)
        entries.confirm(machine)
        entries.stop(machine)
        self.assertNotEqual(self.epitaph(), old)
        self.assertEqual(machine.start(), self.epitaph())
        self.assertNixos(machine.start(), "two")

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
