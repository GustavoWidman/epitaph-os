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
        for path in [self.entries, root / "boot/EFI", root / "proc/sys/kernel", root / "run", root / "nix/var/nix/gcroots"]:
            path.mkdir(parents=True)
        self.oneshot = None
        self.room = 1 << 30
        (root / "boot/l").write_bytes(bytes(300))
        (root / "boot/i").write_bytes(bytes(200))
        self.generations = []

    def set_oneshot(self, entry):
        self.oneshot = entry
        return True

    def free(self):
        return self.room

    def generation(self, name, kernel="kernel", epitaph=True, options=""):
        """A system as NixOS installs it, with its entry on the ESP."""
        system = f"/nix/store/{name}"
        directory = self.path(system)
        directory.mkdir(parents=True)
        for kind in ["linux", "initrd"]:
            (directory / kind).write_text(f"{kind} of {name}")
        boot = {"init": f"{system}/init", "kernelParams": ["quiet"]}
        boot |= {"kernel": f"{system}/linux", "initrd": f"{system}/initrd"}
        (directory / "boot.json").write_text(json.dumps({"org.nixos.bootspec.v1": boot}))
        if epitaph:
            spec = {"options": f"root=/dev/vda2 epitaph.system={system}{options}"}
            for kind, data in [("kernel", kernel), ("loader", "l"), ("initramfs", "i")]:
                (directory / kind).write_text(data)
                spec[kind] = f"{system}/{kind}"
            (directory / "epitaph-boot.json").write_text(json.dumps(spec))
        self.generations.append(system)
        self.entry(system, f"nixos-{name}.conf", len(self.generations))
        return system

    def entry(self, system, name, number):
        """NixOS's entry for `system` as the generation `number`."""
        (self.entries / name).write_text(
            f"title NixOS (Generation {number})\nversion {number}\n"
            f"linux /l\ninitrd /i\noptions init={system}/init quiet\nsort-key nixos\n"
        )

    def profile(self, number):
        """Has the system profile at the generation `number`."""
        link = self.path(entries.PROFILE)
        link.parent.mkdir(parents=True, exist_ok=True)
        link.unlink(missing_ok=True)
        link.symlink_to(f"system-{number}-link")
        generation = link.with_name(f"system-{number}-link")
        if not generation.is_symlink() and number <= len(self.generations):
            generation.symlink_to(self.generations[number - 1])

    def once(self):
        return self.oneshot or super().once()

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

    def top(self):
        """The first entry of the menu, which starts if nothing else is
        selected. The bad ones come last there."""
        def order(path):
            lines = path.read_text().splitlines()
            fields = {k: v for k, _, v in (line.partition(" ") for line in lines)}
            return entries.tries(path) == 0, fields["sort-key"], -int(fields["version"])

        files = [p for p in self.entries.iterdir() if "\nlinux " in p.read_text()]
        return min(files, key=order).name

    def boot_nixos(self, entry):
        text = (self.entries / entry).read_text()
        for name in re.findall(r"^(?:linux|initrd) (\S+)$", text, re.M):
            path = self.esp / name.lstrip("/")
            if not path.exists() or "epitaph" in name and not entries.intact(path):
                raise AssertionError(f"{entry} has no {name}")
        self.booted(re.search(r"init=(\S+)/init", text)[1])

    def booted(self, system):
        link = self.path("/run/booted-system")
        link.unlink(missing_ok=True)
        link.symlink_to(system)

    def start(self):
        """Starts the machine, and returns what runs then."""
        conf = entries.settings(self) if self.config.exists() else {}
        if "default" not in conf:
            conf["default"] = self.top()
        chosen, self.oneshot = self.oneshot, None
        path = chosen and self.first(chosen)
        if not path and "preferred" in conf:
            chosen = conf["preferred"]
            path = self.first(chosen)
            if path and entries.tries(path) == 0:
                path = None
        self.path("/run/epitaph-failed").unlink(missing_ok=True)
        control = self.path("/proc/sys/kernel/epitaph_trial")
        self.path(entries.SWITCHED).unlink(missing_ok=True)
        if not path:
            control.unlink(missing_ok=True)
            self.boot_nixos(conf["default"])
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
        self.booted(re.search(r"epitaph\.system=(\S+)", text)[1])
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
        fsync, unlink, rename = os.fsync, Path.unlink, os.rename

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
            if os.path.islink(old):
                return rename(old, new)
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

    def test_first_switch_on_epitaph_alone(self):
        machine = self.machine
        # systemd-boot started a generation that has no other system.
        line = "initrd=\\EFI\\nixos\\x.efi init=/nix/store/alone/init root=/dev/vda2\n"
        machine.path("/proc/cmdline").write_text(line)
        machine.path("/proc/sys/kernel/epitaph_trial").write_text("0\n")
        machine.switch(machine.generation("one"))
        self.assertNotIn("preferred", entries.settings(machine))
        entry = machine.oneshot
        self.assertEqual(machine.start(), entry)
        entries.confirm(machine)
        self.assertEqual(entries.settings(machine)["preferred"], entry)

    def test_a_switch_back_takes_the_first_start_along(self):
        machine = self.machine
        plain = machine.generation("plain", epitaph=False)
        machine.switch(machine.generation("one"))
        entry = machine.oneshot
        # It also stops for a `test` of the other system, which changes nothing.
        machine.profile(2)
        entries.left(machine)
        self.assertEqual(machine.oneshot, entry)
        machine.profile(1)
        machine.nixos(plain)
        entries.left(machine)
        self.assertNixos(machine.start(), "plain")
        # An entry that somebody else chose stays.
        machine.oneshot = "memtest.conf"
        entries.left(machine)
        self.assertEqual(machine.oneshot, "memtest.conf")

    def test_a_first_start_after_a_switch_back_is_the_only_one(self):
        machine = self.machine
        plain = machine.generation("plain", epitaph=False)
        machine.switch(machine.generation("one"))
        entry = machine.oneshot
        # With `boot` no service runs that would hear of it.
        machine.profile(1)
        machine.nixos(plain)
        self.assertEqual(machine.start(), entry)
        entries.confirm(machine)
        self.assertEqual(machine.read("counts"), "yes")
        self.assertNotIn("preferred", entries.settings(machine))
        entries.stop(machine)
        self.assertNixos(machine.start(), "plain")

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
            self.assertNixos(machine.start(), "one")
        machine.switch(two)
        self.assertEqual(machine.start(), entry)

    def test_nixos_starts_without_a_configuration(self):
        machine = self.machine
        self.proven()
        machine.switch(machine.generation("two"))
        entries.stop(machine)
        for text in [None, "timeout 5\n"]:
            with self.subTest(text=text):
                machine.config.unlink(missing_ok=True)
                if text:
                    machine.config.write_text(text)
                self.assertNixos(machine.start(), "two")

    def test_a_start_without_the_firmware(self):
        machine = self.machine
        self.proven()
        two = machine.generation("two")
        machine.switch(two)
        entry = self.epitaph()
        entries.stop(machine)
        [path] = entries.named(machine, entry)
        [options] = re.findall(r"^options (.*)$", path.read_text(), re.M)
        machine.path("/proc/cmdline").write_text(f"{options} epitaph.kexec")
        # The entry has its try still, so the firmware starts it once if
        # this boot fails, and then the NixOS that ran before the switch.
        self.assertEqual(machine.start(), entry)
        self.assertNixos(machine.start(), "one")
        machine.switch(two)
        machine.path("/proc/cmdline").write_text(f"{options} epitaph.kexec")
        machine.path("/proc/sys/kernel/epitaph_trial").write_text("300\n")
        # Its name says nothing of the firmware.
        (machine.state / "counts").unlink()
        entries.confirm(machine)
        self.assertIsNone(machine.read("counts"))
        machine.write("counts", "yes")
        entries.confirm(machine)
        self.assertEqual(machine.start(), entry)

    def without_the_firmware(self, machine):
        """The kernel that ran shut down in order and started the next one."""
        entries.stop(machine)
        line = machine.path("/proc/cmdline").read_text().removesuffix(" epitaph.kexec")
        machine.path("/proc/cmdline").write_text(f"{line} epitaph.kexec")

    def test_no_restart_after_a_start_without_the_firmware(self):
        machine = self.machine
        self.proven()
        entries.stop(machine)
        entry = self.epitaph()
        self.assertEqual(machine.start(), entry)
        for _ in range(2):
            self.without_the_firmware(machine)
            entries.confirm(machine, 0)
        self.assertNixos(machine.start(), "one")
        self.assertNixos(machine.start(), "one")
        # A shutdown in order still gives the try back.
        machine.switch("/nix/store/one")
        self.assertEqual(machine.start(), entry)
        self.without_the_firmware(machine)
        entries.confirm(machine, 0)
        entries.stop(machine)
        self.assertEqual(machine.start(), entry)

    def test_crashes_in_a_row(self):
        machine = self.machine
        self.proven()
        entry = self.epitaph()
        for _ in range(entries.RESTARTS):
            self.assertEqual(machine.start(), entry)
            entries.confirm(machine)
        self.assertNixos(machine.start(), "one")

    def test_one_restart(self):
        machine = self.machine
        # The boot of this ends without a shutdown as well.
        self.proven()
        self.assertEqual(machine.start(), self.epitaph())
        entries.confirm(machine, 1)
        self.assertNixos(machine.start(), "one")

    def test_without_restarts_the_first_crash_leads_to_nixos(self):
        machine = self.machine
        machine.switch(machine.generation("one"))
        entry = machine.oneshot
        # The boot that finds out whether the firmware counts, and another.
        for _ in range(2):
            self.assertEqual(machine.start(), entry)
            entries.confirm(machine, 0)
            entries.stop(machine)
        self.assertEqual(machine.start(), entry)
        entries.confirm(machine, 0)
        for _ in range(2):
            self.assertNixos(machine.start(), "one")

    def test_without_restarts_the_first_boot_of_all_may_crash(self):
        machine = self.machine
        machine.switch(machine.generation("one"))
        entry = machine.oneshot
        self.assertEqual(machine.start(), entry)
        entries.confirm(machine, 0)
        self.assertNixos(machine.start(), "one")

    def test_checks_that_fail_for_long_count_as_crashes(self):
        machine = self.machine
        self.proven()
        for _ in range(entries.RESTARTS):
            machine.path("/run/epitaph-failed").touch()
            entries.stop(machine)
            self.assertEqual(machine.start(), self.epitaph())
            entries.confirm(machine)
        machine.path("/run/epitaph-failed").touch()
        entries.stop(machine)
        self.assertNixos(machine.start(), "one")

    def test_a_shutdown_forgives_crashes(self):
        machine = self.machine
        self.proven()
        for _ in range(entries.RESTARTS):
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
        self.assertNixos(machine.start(), "one")
        machine.oneshot = old
        self.assertEqual(machine.start(), old)
        entries.confirm(machine)
        entries.stop(machine)
        self.assertNixos(machine.start(), "one")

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
                        self.assertRegex(machine.start(), "^(epitaph-)?nixos-")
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

    def test_power_goes_at_the_confirmation_without_the_firmware(self):
        def prepare(machine):
            self.proven()
            entries.stop(machine)
            machine.start()
            self.without_the_firmware(machine)

        self.cuts(prepare, lambda machine: entries.confirm(machine, 0))

    def test_power_goes_at_the_shutdown(self):
        def prepare(machine):
            self.proven()
            for _ in range(entries.RESTARTS):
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

        def last(machine):
            another(machine)
            (machine.entries / "nixos-one.conf").unlink()

        self.cuts(last, lambda machine: machine.switch("/nix/store/two"))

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

    def test_a_command_line_that_the_loader_refuses(self):
        def longest(machine):
            lines = [p.read_text().split("\noptions ")[1] for p in machine.entries.glob("epitaph-*")]
            return max(len(line.removesuffix("\n")) for line in lines)

        machine = self.machine
        self.proven()
        room = entries.COMMAND_LINE_MAX - longest(machine) - 1
        machine.switch(machine.generation("two", options=" " + "x" * room))
        self.assertEqual(longest(machine), entries.COMMAND_LINE_MAX)
        long = machine.generation("six", options=" " + "x" * (room + 1))
        machine.nixos(long)

        def esp():
            return {p: p.read_bytes() for p in machine.esp.rglob("*") if p.is_file()}

        before = esp()
        with self.assertRaisesRegex(entries.Problem, " 1 characters too long"):
            entries.install(machine, long)
        self.assertEqual(esp(), before)
        # It stays in the menu of NixOS, and keeps no other from its entry.
        machine.switch("/nix/store/two")
        self.assertEqual(len(list(machine.entries.glob("epitaph-*"))), 2)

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

    def test_a_damaged_file_is_written_again(self):
        machine = self.machine
        system = self.proven()
        whole = {path: path.read_bytes() for path in machine.files.iterdir()}
        for path, data in whole.items():
            path.write_bytes(data + b"x" if data == b"l" else b"")
        machine.switch(system)
        self.assertEqual({p: p.read_bytes() for p in machine.files.iterdir()}, whole)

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

    def test_generations_of_the_same_system(self):
        machine = self.machine
        one = machine.generation("one")

        def chosen():
            machine.switch(one)
            [path] = machine.entries.glob("epitaph-*")
            fields = dict(line.split(" ", 1) for line in path.read_text().splitlines())
            self.assertEqual(entries.installed(machine)[one]["version"], fields["version"])
            return int(fields["version"])

        # The names of their files are hashes, in any order. A number has as
        # many digits as it needs.
        for names in itertools.permutations(["nixos-a.conf", "nixos-b.conf", "nixos-one.conf"]):
            for name, number in zip(names, [2, 9, 10]):
                machine.entry(one, name, number)
            with self.subTest(names):
                machine.path(entries.PROFILE).unlink(missing_ok=True)
                self.assertEqual(chosen(), 10)
                for number in [2, 9, 10]:
                    machine.profile(number)
                    self.assertEqual(chosen(), number)
                # Another generation, of another system.
                machine.profile(11)
                self.assertEqual(chosen(), 10)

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
        self.assertKept(machine.start(), "one")

    def assertKept(self, started, name):
        """The entry is not of NixOS's installer, and starts `name`."""
        self.assertRegex(started, r"^epitaph-nixos-\w+\.conf$")
        system = f"/nix/store/{name}"
        self.assertEqual(os.readlink(self.machine.path("/run/booted-system")), system)
        self.assertEqual(os.readlink(self.machine.path(entries.ROOT)), system)

    def test_a_generation_of_epitaph_waits_for_its_nixos(self):
        machine = self.machine
        self.proven()
        two = machine.generation("two")
        machine.switch(two)
        entries.stop(machine)
        machine.start()
        self.assertNixos(machine.start(), "one")
        entries.seen(machine)
        self.assertNixos(machine.start(), "one")
        # Somebody picks it in the menu.
        machine.boot_nixos("nixos-two.conf")
        entries.seen(machine)
        self.assertEqual(os.readlink(machine.path(entries.ROOT)), two)
        self.assertNixos(machine.start(), "two")

    def test_a_switch_on_nixos_chooses_at_once(self):
        machine = self.machine
        self.proven()
        machine.start()
        self.assertNixos(machine.start(), "one")
        machine.switch(machine.generation("two"))
        # The one that runs passes its checks only after that.
        entries.seen(machine)
        machine.start()
        self.assertNixos(machine.start(), "two")

    def test_the_title_has_the_version_of_epitaph(self):
        machine = self.machine
        linux = "NixOS (Generation 7 NixOS 27.05 (Linux 7.3.9), built on 2026-12-24)"
        for version, title in [
            ({"version": "1.2.3"}, "Epitaph 1.2.3 (NixOS (Generation 7 NixOS 27.05, built on 2026-12-24))"),
            ({"version": ""}, f"Epitaph ({linux})"),
            ({}, f"Epitaph ({linux})"),
        ]:
            with self.subTest(version):
                system = machine.generation(f"titled-{version.get('version', 'none')}")
                path = machine.path(f"{system}/epitaph-boot.json")
                path.write_text(json.dumps(json.loads(path.read_text()) | version))
                made = entries.Generation(machine, system, {"title": linux}, 0)
                self.assertEqual(made.text.decode().splitlines()[0], f"title {title}")

    def test_the_last_nixos_outlives_its_generation(self):
        machine = self.machine
        self.proven()
        (machine.entries / "nixos-one.conf").unlink()
        for name in ["two", "three"]:
            machine.switch(machine.generation(name))
            entries.stop(machine)
            machine.start()
            entries.confirm(machine)
        for path in machine.files.glob("*-linux"):
            path.write_bytes(b"")
        machine.switch("/nix/store/three")
        entries.stop(machine)
        machine.start()
        self.assertKept(machine.start(), "one")
        # NixOS writes its entry again, as after a rollback.
        entry = machine.entries / "nixos-one.conf"
        entry.write_text("title NixOS\nlinux /l\noptions init=/nix/store/one/init\nsort-key nixos\n")
        machine.switch("/nix/store/one")
        self.assertEqual(list(machine.entries.glob("epitaph-nixos-*")), [])
        self.assertEqual(list(machine.files.glob("*-linux")), [])

    def test_the_last_nixos_cannot_be_kept(self):
        def secrets(machine):
            path = machine.path("/nix/store/one/boot.json")
            boot = json.loads(path.read_text())
            boot["org.nixos.bootspec.v1"]["initrdSecrets"] = "/nix/store/secrets"
            path.write_text(json.dumps(boot))

        def full(machine):
            machine.room = entries.SLACK

        def gone(machine):
            shutil.rmtree(machine.path("/nix/store/one"))

        for spoil in [secrets, full, gone]:
            with self.subTest(spoil.__name__), tempfile.TemporaryDirectory() as directory:
                self.machine = machine = Machine(directory)
                self.proven()
                (machine.entries / "nixos-one.conf").unlink()
                spoil(machine)
                machine.switch(machine.generation("two"))
                entries.stop(machine)
                machine.start()
                self.assertNixos(machine.start(), "two")

    def test_status(self):
        def status():
            with mock.patch("builtins.print") as printed:
                entries.status(self.machine)
            return "\n".join(call.args[0] for call in printed.call_args_list)

        machine = self.machine
        self.proven()
        machine.switch(machine.generation("two"))
        self.assertRegex(status(), r"installed:  Epitaph \(NixOS \(Generation 2\)\)\n +starts next")
        self.assertRegex(status(), r"falls back: NixOS \(Generation 1\)\n +/nix/store/one")
        entries.stop(machine)
        machine.start()
        machine.start()
        self.assertRegex(status(), r"runs:       NixOS \(Generation 1\)\n +/nix/store/one")
        self.assertRegex(status(), r"installed:  Epitaph \(NixOS \(Generation 2\)\)\n +its boot failed")

    def test_status_of_one_start(self):
        def outcome():
            with mock.patch("builtins.print") as printed:
                entries.status(machine)
            lines = [call.args[0].strip() for call in printed.call_args_list]
            return lines[next(i for i, line in enumerate(lines) if line.startswith("installed:")) + 1]

        machine = self.machine
        directory = machine.path("/sys/firmware/efi/efivars")
        directory.mkdir(parents=True)
        variable = directory / f"LoaderEntryOneShot-{entries.LOADER}"
        machine.booted(machine.generation("one"))
        machine.switch("/nix/store/one")
        entry, machine.oneshot = machine.oneshot, None
        self.assertEqual(outcome(), "is not selected")
        # The boot loader takes the name with or without the zero at its end.
        for end in ("", "\0"):
            variable.write_bytes(b"\7\0\0\0" + (entry + end).encode("utf-16-le"))
            self.assertEqual(outcome(), "starts next, once")
        variable.write_bytes(b"\7\0\0\0" + "nixos-one.conf".encode("utf-16-le"))
        self.assertEqual(outcome(), "is not selected")

    def test_no_room(self):
        machine = self.machine
        self.proven()
        two = machine.generation("two", kernel="other")
        machine.nixos(two)
        # The next kernel and initrd of NixOS have to fit as well.
        machine.room = entries.SLACK + len("other") + 499
        with self.assertRaises(entries.Problem):
            entries.install(machine, two)
        self.assertNixos(machine.start(), "one")
        machine.start()
        machine.room += 1
        machine.switch(two)
        self.assertEqual(machine.start(), self.epitaph())
        machine.room = 0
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

    def test_a_default_that_ignores_the_count(self):
        machine = self.machine
        directory = machine.path("/sys/firmware/efi/efivars")
        directory.mkdir(parents=True)
        variable = directory / f"LoaderEntryDefault-{entries.LOADER}"
        system = machine.generation("one")
        for entry, warns in [("nixos-one.conf", False), ("epitaph-0123.conf", True)]:
            with self.subTest(entry=entry):
                self.said.clear()
                variable.write_bytes(b"\6\0\0\0" + f"{entry}\0".encode("utf-16-le"))
                machine.switch(system)
                self.assertEqual(any("LoaderEntryDefault" in text for text in self.said), warns)


if __name__ == "__main__":
    unittest.main()
