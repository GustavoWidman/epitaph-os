"""Epitaph's entries in systemd-boot, beside those that NixOS writes.

`install SYSTEM` runs after NixOS's own installer. It gives each generation
that has an entry one of Epitaph, and has the machine start SYSTEM's next.
`confirm` and `stop` run on Epitaph, once the boot is good and as it ends.

An entry is armed with one try. systemd-boot takes that away, by renaming
the entry, before it starts the kernel, and passes over an entry without
tries for the default one, which is of NixOS. Only a boot that was confirmed
arms its entry again. See docs/installed.md.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

# Room that stays free on the ESP: for systemd-boot's own files, and for the
# temporary copies of the loader's configuration.
SLACK = 1 << 20
# Boots in a row that were confirmed and then ended without a shutdown.
CRASHES = 3
LOADER = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
SECURE_BOOT = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"


class Problem(Exception):
    pass


def say(text):
    print(f"epitaph: {text}", file=sys.stderr, flush=True)


class Machine:
    """The paths and programs of the machine, which tests replace."""

    def __init__(self, esp, state="/var/lib/epitaph", root="/", bootctl="bootctl"):
        self.esp = Path(esp)
        self.entries = self.esp / "loader/entries"
        self.config = self.esp / "loader/loader.conf"
        self.files = self.esp / "EFI/epitaph"
        self.state = Path(state)
        self.root = Path(root)
        self.bootctl = bootctl

    def path(self, name):
        return self.root / str(name).lstrip("/")

    def on_epitaph(self):
        return self.path("/proc/sys/kernel/epitaph_trial").exists()

    def set_oneshot(self, entry):
        command = [self.bootctl, f"--esp-path={self.esp}", "set-oneshot", entry]
        return subprocess.run(command).returncode == 0

    def variable(self, name):
        try:
            # The first four bytes are the variable's attributes.
            return self.path(f"/sys/firmware/efi/efivars/{name}").read_bytes()[4:]
        except OSError:
            return None

    def free(self):
        room = os.statvfs(self.esp)
        return room.f_bavail * room.f_frsize

    # What the machine knows about itself.

    def read(self, name):
        try:
            return (self.state / name).read_text().strip()
        except FileNotFoundError:
            return None

    def write(self, name, text):
        self.state.mkdir(mode=0o755, parents=True, exist_ok=True)
        replace(self.state / name, f"{text}\n".encode())


def sync(directory):
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def replace(path, data):
    """Puts `data` at `path`, or leaves what was there."""
    new = path.with_name(path.name + ".new")
    with open(new, "wb") as file:
        file.write(data)
        file.flush()
        os.fsync(file.fileno())
    os.rename(new, path)
    sync(path.parent)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def named(machine, entry):
    """The files of the entry with the id `entry`: with a count, or none."""
    stem = entry.removesuffix(".conf")
    pattern = re.compile(re.escape(stem) + r"(\+\d+(-\d+)?)?\.conf")
    return sorted(p for p in machine.entries.iterdir() if pattern.fullmatch(p.name))


def tries(path):
    """The tries an entry's name has left, or None if nobody counts them."""
    count = re.search(r"\+(\d+)(-\d+)?\.conf$", path.name)
    return int(count[1]) if count else None


def arm(machine, entry):
    """Gives the entry one try, whatever happened to it."""
    armed = machine.entries / f"{entry.removesuffix('.conf')}+1.conf"
    paths = named(machine, entry)
    if not paths:
        raise Problem(f"{entry} is not on the ESP")
    for extra in paths[1:]:
        extra.unlink()
    if paths[0] != armed:
        os.rename(paths[0], armed)
    sync(machine.entries)


def settings(machine):
    lines = machine.config.read_text().splitlines()
    return {k: v.strip() for k, _, v in (line.partition(" ") for line in lines)}


def prefer(machine, entry):
    """Has systemd-boot start `entry` while it has tries, or never again."""
    lines = machine.config.read_text().splitlines()
    kept = [line for line in lines if line.split(" ")[0] != "preferred"]
    if entry is not None:
        kept.append(f"preferred {entry}")
    if kept != lines:
        replace(machine.config, "".join(f"{line}\n" for line in kept).encode())


class Generation:
    """A system with an Epitaph half, by the entry that NixOS gave it."""

    def __init__(self, machine, system, title, version):
        self.system = system
        spec = json.loads(machine.path(f"{system}/epitaph-boot.json").read_text())
        self.sources, names = {}, {}
        for kind, suffix in [("loader", "efi"), ("kernel", "elf"), ("initramfs", "cpio")]:
            source = machine.path(spec[kind])
            name = f"{digest(source.read_bytes())[:32]}-{kind}.{suffix}"
            self.sources[name] = source
            names[kind] = f"/EFI/epitaph/{name}"
        options = f"epitaph.kernel={names['kernel']} epitaph.initramfs={names['initramfs']}"
        head = [f"title Epitaph ({title})", f"version {version}", "sort-key epitaph"]
        # Not `efi`, as systemd-boot counts the tries of `linux` and `uki` only.
        head.append(f"linux {names['loader']}")
        body = "\n".join(head + [options, spec["options"]])
        # The running system finds its own entry by this.
        self.name = f"epitaph-{digest(body.encode())[:32]}"
        self.entry = f"{self.name}.conf"
        text = head + [f"options {options} epitaph.entry={self.name} {spec['options']}"]
        self.text = "".join(f"{line}\n" for line in text).encode()


def generations(machine):
    """The systems that NixOS's entries start and that have an Epitaph half."""
    found = {}
    for path in sorted(machine.entries.glob("nixos-*.conf")):
        lines = path.read_text().splitlines()
        fields = {k: v for k, _, v in (line.partition(" ") for line in lines)}
        init = re.search(r"(?:^| )init=(\S+)/init(?: |$)", fields.get("options", ""))
        if init and machine.path(f"{init[1]}/epitaph-boot.json").exists():
            title, version = fields.get("title", ""), fields.get("version", "0")
            found[init[1]] = Generation(machine, init[1], title, version)
    return found


def install(machine, system):
    # The installer of NixOS has just written the configuration, without
    # `preferred`: the machine starts NixOS until the end of this.
    system = str(system)
    found = generations(machine)
    chosen = found.get(system)
    if chosen is None:
        raise Problem(f"NixOS wrote no entry for {system}")
    machine.files.mkdir(parents=True, exist_ok=True)

    # First what no generation names, which makes room.
    kept = {generation.entry for generation in found.values()}
    for path in machine.entries.glob("epitaph-*"):
        if re.sub(r"\+\d+(-\d+)?\.conf$", ".conf", path.name) not in kept:
            path.unlink()
    files = {name for generation in found.values() for name in generation.sources}
    for path in machine.files.iterdir():
        if path.name not in files:
            path.unlink()

    others = [generation for generation in found.values() if generation is not chosen]
    for generation in [chosen, *others]:
        missing = {
            name: source
            for name, source in generation.sources.items()
            if not (machine.files / name).exists()
        }
        need = sum(source.stat().st_size for source in missing.values()) + SLACK
        if missing and need > machine.free():
            text = f"{machine.esp} has no room for the {need} bytes of {generation.system}"
            if generation is chosen:
                raise Problem(f"{text}; the machine starts NixOS")
            say(text)
            continue
        for name, source in missing.items():
            copy(source, machine.files / name)
        paths = named(machine, generation.entry)
        if not paths:
            replace(machine.entries / f"{generation.name}+1.conf", generation.text)

    machine.write("crashes", 0)
    machine.write("chosen", chosen.entry)
    start(machine, chosen.entry)


def copy(source, path):
    new = path.with_name(path.name + ".new")
    with open(source, "rb") as old, open(new, "wb") as file:
        shutil.copyfileobj(old, file)
        file.flush()
        os.fsync(file.fileno())
    os.rename(new, path)
    sync(path.parent)


def start(machine, entry):
    """Has the next boot start the entry, by the means that are proven."""
    if (machine.variable(SECURE_BOOT) or b"\0")[:1] == b"\1":
        say("Secure Boot is on, and Epitaph's loader is not signed. The machine starts NixOS.")
        return
    if machine.variable(f"LoaderEntryPreferred-{LOADER}") is not None:
        say("the EFI variable LoaderEntryPreferred overrides loader.conf. Remove it to start Epitaph.")
    counts = machine.read("counts")
    if counts == "no":
        say(
            "this machine's firmware did not lower the count of an entry, so a boot that"
            " fails could repeat for ever. NixOS stays the default. Start Epitaph once with"
            f" `bootctl set-oneshot {entry}`, or remove {machine.state}/counts to test again."
        )
        return
    arm(machine, entry)
    if counts == "yes":
        prefer(machine, entry)
        say(f"the next boot starts {entry}")
    elif machine.on_epitaph():
        say("whether this machine counts boots is not known yet. Switch from NixOS, or confirm this boot first.")
    elif machine.set_oneshot(entry):
        say(f"the next boot starts {entry}, once, to see whether the firmware counts boots")
    else:
        say(f"cannot select {entry} for one boot. The machine starts NixOS.")


def booted(machine):
    line = machine.path("/proc/cmdline").read_text().split()
    names = [w.removeprefix("epitaph.entry=") for w in line if w.startswith("epitaph.entry=")]
    if not names:
        raise Problem("no entry of an installed system started this boot")
    return f"{names[-1]}.conf"


def confirm(machine):
    """The boot is good: keeps it running, and allows the next one."""
    # The system stays up even if the rest fails, which costs the next boot.
    machine.path("/proc/sys/kernel/epitaph_trial").write_text("0\n")
    entry = booted(machine)
    crashes = int(machine.read("crashes") or 0)
    # A shutdown takes this back.
    machine.write("crashes", crashes + 1)
    if machine.read("counts") is None:
        paths = named(machine, entry)
        if not paths:
            raise Problem(f"{entry} is not on the ESP")
        counted = tries(paths[0]) == 0
        machine.write("counts", "yes" if counted else "no")
        if counted:
            # Arm it first, so that it is never the choice without a count.
            arm(machine, entry)
            if machine.read("chosen") == entry:
                prefer(machine, entry)
    if machine.read("counts") == "no":
        say("the firmware did not lower the count of this boot's entry. NixOS stays the default.")
    elif crashes >= CRASHES:
        say(f"the last {crashes} boots crashed. The next one starts NixOS, unless this one shuts down.")
    else:
        arm(machine, entry)
        say(f"confirmed {entry}")


def stop(machine):
    """The system shuts down in order."""
    machine.write("crashes", 0)
    if machine.read("counts") == "yes":
        arm(machine, booted(machine))


def main(arguments):
    esp, action, *rest = arguments
    machine = Machine(esp)
    try:
        if action == "install":
            install(machine, *rest)
        else:
            {"confirm": confirm, "stop": stop}[action](machine)
    except (Problem, OSError) as error:
        say(error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
