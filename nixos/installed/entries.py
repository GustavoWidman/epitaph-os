"""Epitaph's entries in systemd-boot, beside those that NixOS writes.

`install SYSTEM` runs after NixOS's own installer. It gives each generation
that has an entry one of Epitaph, and has the machine start SYSTEM's next.
`confirm` and `stop` run on Epitaph, once the boot is good and as it ends.
`seen` runs on NixOS once its boot is good, and `left` once a switch there took
this module away. `status` runs on both.

An entry is armed with one try. systemd-boot takes that away, by renaming
the entry, before it starts the kernel, and passes over an entry without
tries for the default one, which is of NixOS. Only a boot that was confirmed
arms its entry again. The power may go at any write, and FAT has no journal:
what is on the ESP must lead back to NixOS after each. See docs/installed.md.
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
# The characters that the loader has room for, as in crates/boot/src/lib.rs. It
# starts no entry with more options, and the firmware may then wait for a key.
COMMAND_LINE_MAX = 3792
# Boots in a row that were confirmed and then ended without a shutdown.
RESTARTS = 3
LOADER = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f"
# Has the garbage collector keep the NixOS that the machine returns to.
ROOT = "/nix/var/nix/gcroots/epitaph-nixos"
# Links to `system-N-link`, where N is the number of the current generation.
PROFILE = "/nix/var/nix/profiles/system"
# There is one once a switch on NixOS has chosen what to return to.
SWITCHED = "/run/epitaph-switched"
COUNTS = {
    "yes": "counts boots",
    "no": "does not count boots, so NixOS stays the default",
    None: "may count boots, which the first boot of Epitaph shows",
}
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

    def once(self):
        """The entry that starts next and only then, or an empty string."""
        value = self.variable(f"LoaderEntryOneShot-{LOADER}") or b""
        return value.decode("utf-16-le", "replace").rstrip("\0")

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


def create(path, data):
    """Writes a file whose name says whether it is whole. No rename, as FAT may
    keep both names of one on the same clusters if the power goes."""
    try:
        with open(path, "xb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
    except OSError:
        path.unlink(missing_ok=True)
        raise
    sync(path.parent)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def identity(head, files, options):
    """The name of an entry, by what is in it."""
    return f"epitaph-{digest(chr(10).join([head, files, options]).encode())[:32]}"


def named(machine, entry):
    """The files of the entry with the id `entry`: with a count, or none."""
    stem = entry.removesuffix(".conf")
    pattern = re.compile(re.escape(stem) + r"(\+\d+(-\d+)?)?\.conf")
    return sorted(p for p in machine.entries.iterdir() if pattern.fullmatch(p.name))


def count(path):
    """The tries an entry's name has left and those that were taken. The first
    is None if nobody counts them."""
    found = re.search(r"\+(\d+)(?:-(\d+))?\.conf$", path.name)
    return (int(found[1]), int(found[2] or 0)) if found else (None, 0)


def tries(path):
    return count(path)[0]


def whole(path):
    """Whether a file has all of the entry that its name says."""
    text = path.read_bytes().decode(errors="replace")
    name = re.sub(r"(\+\d+(-\d+)?)?\.conf$", "", path.name)
    head, _, line = text.partition("\noptions ")
    files, _, options = line.partition(f" epitaph.entry={name} ")
    return text.endswith("\n") and identity(head, files, options.removesuffix("\n")) == name


def arm(machine, entry):
    """Gives the entry one try, whatever happened to it.

    systemd-boot names a file for the boots that it took. If it finds that
    name taken, it starts the entry without taking the try, again and again.
    So the new file counts on from the old ones, and as they go only once it
    is there, there is always one that stands for the entry."""
    paths = named(machine, entry)
    if not paths:
        raise Problem(f"{entry} is not on the ESP")
    good = [path for path in paths if whole(path)]
    if not good:
        raise Problem(f"{entry} is damaged on the ESP")
    data = good[0].read_bytes()
    taken = max(count(path)[1] for path in paths)
    suffix = f"+1-{taken}" if taken else "+1"
    armed = machine.entries / f"{entry.removesuffix('.conf')}{suffix}.conf"
    # What could start under a name that is taken goes first.
    for path in paths:
        if tries(path) != 0 and (path != armed or path not in good):
            path.unlink()
    if not armed.exists():
        sync(machine.entries)
        create(armed, data)
    for path in paths:
        if tries(path) == 0:
            path.unlink()
    sync(machine.entries)


def disarm(machine, entry):
    """Takes the tries of the entry, which the firmware did not take.

    The new file has a number that systemd-boot does not give the entry next:
    if the power goes before the old one does, that one still loses its try."""
    paths = named(machine, entry)
    armed = [path for path in paths if tries(path) != 0]
    good = [path for path in armed if whole(path)]
    if good:
        taken = max(count(path)[1] for path in paths) + 2
        spent = machine.entries / f"{entry.removesuffix('.conf')}+0-{taken}.conf"
        create(spent, good[0].read_bytes())
    for path in armed:
        path.unlink()
    sync(machine.entries)


def settings(machine):
    lines = machine.config.read_text().splitlines()
    return {k: v.strip() for k, _, v in (line.partition(" ") for line in lines)}


def select(machine, **entries):
    """Has systemd-boot start the entry `preferred` while it has tries, and
    otherwise `default`. What is not given stays as it is."""
    lines = machine.config.read_text().splitlines()
    new = [line for line in lines if line.split(" ")[0] not in entries]
    new += [f"{key} {entry}" for key, entry in entries.items()]
    if new != lines:
        replace(machine.config, "".join(f"{line}\n" for line in new).encode())


class Generation:
    """A system with an Epitaph half, by the entry that NixOS gave it."""

    def __init__(self, machine, system, fields, room):
        self.system = system
        # What the kernel and the initrds of its NixOS half take on the ESP.
        self.room = room
        spec = json.loads(machine.path(f"{system}/epitaph-boot.json").read_text())
        self.sources, names = {}, {}
        for kind, suffix in [("loader", "efi"), ("kernel", "elf"), ("initramfs", "cpio")]:
            source = machine.path(spec[kind])
            name = f"{digest(source.read_bytes())[:32]}-{kind}.{suffix}"
            self.sources[name] = source
            names[kind] = f"/EFI/epitaph/{name}"
        options = f"epitaph.kernel={names['kernel']} epitaph.initramfs={names['initramfs']}"
        epitaph, title = "Epitaph", fields.get("title", "")
        # A generation without it keeps the entry that it has.
        if version := spec.get("version"):
            epitaph = f"Epitaph {version}"
            # The kernel of the NixOS half, which this entry does not start.
            title = re.sub(r" \(Linux [^()]*\)", "", title)
        head = [
            f"title {epitaph} ({title})",
            f"version {fields.get('version', '0')}",
            # Behind the entry of NixOS. systemd-boot starts the first of all
            # if loader.conf is lost, or if its default is.
            f"sort-key {fields.get('sort-key', 'nixos')}-epitaph",
        ]
        # Not `efi`, as systemd-boot counts the tries of `linux` and `uki` only.
        head.append(f"linux {names['loader']}")
        # The running system finds its own entry by this.
        self.name = identity("\n".join(head), options, spec["options"])
        self.entry = f"{self.name}.conf"
        options = f"{options} epitaph.entry={self.name} {spec['options']}"
        self.over = len(options.encode("utf-16-le")) // 2 - COMMAND_LINE_MAX
        text = head + [f"options {options}"]
        self.text = "".join(f"{line}\n" for line in text).encode()


class Fallback:
    """The NixOS that the machine returns to. That is the one of the last switch
    on NixOS, or one that ran and passed the checks since. A switch on Epitaph
    leaves it as it is, since nobody has seen the new one start.

    NixOS's installer removes the entry of a generation that is gone, or over
    `configurationLimit`. Then this has an entry and files of its own."""

    def __init__(self, machine, state, own):
        self.system, self.title = state["system"], state["title"]
        self.sources, self.text = {}, None
        if self.system in own:
            self.entry = own[self.system]["id"]
            return
        boot = json.loads(machine.path(f"{self.system}/boot.json").read_text())
        spec = boot["org.nixos.bootspec.v1"]
        tree = boot.get("org.nixos.systemd-boot", {}).get("devicetree")
        if spec.get("initrdSecrets") or boot.get("org.nixos.extra-initrd.v1", {}).get("paths"):
            raise Problem(f"{self.title} needs more than its store path has to start")
        head = [f"title {self.title}, kept", f"version {state['version']}"]
        head.append(f"sort-key {state['sort-key']}")
        for key, path in [("linux", spec["kernel"]), ("initrd", spec["initrd"]), ("devicetree", tree)]:
            if path:
                source = machine.path(path)
                name = f"{digest(source.read_bytes())[:32]}-{key}"
                self.sources[name] = source
                head.append(f"{key} /EFI/epitaph/{name}")
        options = " ".join([f"init={spec['init']}", *spec["kernelParams"]])
        self.text = "".join(f"{line}\n" for line in [*head, f"options {options}"]).encode()
        self.entry = f"epitaph-nixos-{digest(self.text)[:32]}.conf"


def current(machine):
    """The number of the generation that the system profile is at, or None."""
    try:
        link = os.readlink(machine.path(PROFILE))
    except OSError:
        return None
    number = re.fullmatch(r"(?:.*/)?system-(\d+)-link", link)
    return int(number[1]) if number else None


def is_left(machine):
    """Whether the system profile is at a system without a half for Epitaph."""
    link = machine.path(PROFILE)
    try:
        system = os.readlink(link.parent / os.readlink(link))
    except OSError:
        return False
    return not machine.path(f"{system}/epitaph-boot.json").exists()


def installed(machine):
    """The systems that NixOS's entries start, with the fields of the entry.
    Of generations with the same system, the current one counts, or else the
    newest. The names of the entries are hashes, whose order says nothing."""
    now = current(machine)

    def rank(fields):
        number = fields.get("version", "")
        number = int(number) if number.isdecimal() else 0
        return number == now, number

    found = {}
    for path in sorted(machine.entries.glob("nixos-*.conf")):
        lines = path.read_text().splitlines()
        fields = {k: v for k, _, v in (line.partition(" ") for line in lines)}
        init = re.search(r"(?:^| )init=(\S+)/init(?: |$)", fields.get("options", ""))
        if not init or init[1] in found and rank(found[init[1]]) >= rank(fields):
            continue
        files = [l.split(" ", 1)[1] for l in lines if l.startswith(("linux ", "initrd "))]
        files = [machine.esp / name.lstrip("/") for name in files]
        room = sum(file.stat().st_size for file in files if file.exists())
        found[init[1]] = fields | {"id": path.name, "room": room}
    return found


def generations(machine, own):
    """Those of the systems that have an Epitaph half."""
    return {
        system: Generation(machine, system, fields, fields["room"])
        for system, fields in own.items()
        if machine.path(f"{system}/epitaph-boot.json").exists()
    }


def keep(machine, system, fields):
    """Notes that the machine returns to `system`."""
    state = {
        "system": system,
        "title": fields.get("title", ""),
        "version": fields.get("version", "0"),
        "sort-key": fields.get("sort-key", "nixos"),
    }
    machine.write("nixos", json.dumps(state))
    root(machine, system)


def root(machine, system):
    """Has the garbage collector leave `system` alone."""
    link = machine.path(ROOT)
    new = link.with_name(link.name + ".new")
    new.unlink(missing_ok=True)
    new.symlink_to(system)
    os.rename(new, link)


def last_seen(machine):
    """What `keep` noted, if the system is still there."""
    state = json.loads(machine.read("nixos") or "null")
    return state if state and machine.path(state["system"]).exists() else None


def fallback(machine, own):
    """The NixOS that the machine returns to, or None if NixOS's installer is
    to choose."""
    state = last_seen(machine)
    try:
        return Fallback(machine, state, own) if state else None
    except (Problem, OSError, KeyError, ValueError) as error:
        say(f"cannot keep the last NixOS that ran, so the new one takes its place: {error}")
        return None


def install(machine, system):
    # The installer of NixOS has just written the configuration, without
    # `preferred`: the machine starts NixOS until the end of this.
    system = str(system)
    own = installed(machine)
    found = generations(machine, own)
    chosen = found.get(system)
    if chosen is None:
        raise Problem(f"NixOS wrote no entry for {system}")
    if chosen.over > 0:
        raise Problem(
            f"the kernel's command line of {system} is {chosen.over} characters too long for"
            " Epitaph's loader. Shorten boot.kernelParams. The machine starts NixOS"
        )
    # An older one of that kind gets no entry.
    found = {name: generation for name, generation in found.items() if generation.over <= 0}
    machine.files.mkdir(parents=True, exist_ok=True)
    state = last_seen(machine)
    if state and machine.on_epitaph():
        root(machine, state["system"])
    else:
        keep(machine, system, own[system])
        machine.path(SWITCHED).touch()
    last = fallback(machine, own)

    # First what no generation names, which makes room.
    kept = {generation.entry for generation in found.values()}
    if last:
        kept.add(last.entry)
    for path in machine.entries.glob("epitaph-*"):
        if re.sub(r"\+\d+(-\d+)?\.conf$", ".conf", path.name) not in kept:
            path.unlink()
    files = {name for generation in found.values() for name in generation.sources}
    if last:
        files |= last.sources.keys()
    for path in machine.files.iterdir():
        if path.name not in files:
            path.unlink()

    # A damaged file goes as a missing one does.
    present = {path.name for path in machine.files.iterdir() if intact(path)}
    if last and last.text:
        try:
            fill(machine, last.title, last.sources, present, 0)
            path = machine.entries / last.entry
            if not path.exists() or path.read_bytes() != last.text:
                path.unlink(missing_ok=True)
                create(path, last.text)
        except Problem as problem:
            say(problem)
            last = None
    if last and last.system != system:
        select(machine, default=last.entry)
        say(f"if a boot fails, the machine returns to {last.title}, the last that ran")

    others = [generation for generation in found.values() if generation is not chosen]
    for generation in [chosen, *others]:
        try:
            # A next generation of NixOS has to fit as well.
            fill(machine, generation.system, generation.sources, present, chosen.room)
        except Problem as problem:
            if generation is chosen:
                raise Problem(f"{problem}; the machine starts NixOS") from None
            say(problem)
            continue
        paths = named(machine, generation.entry)
        if not any(whole(path) for path in paths):
            for path in paths:
                path.unlink()
            create(machine.entries / f"{generation.name}+1.conf", generation.text)

    machine.write("crashes", 0)
    machine.write("chosen", chosen.entry)
    start(machine, chosen.entry)


def fill(machine, what, sources, present, spare):
    """Copies the files that are not `present`, and leaves `spare` bytes."""
    missing = {name: source for name, source in sources.items() if name not in present}
    need = sum(source.stat().st_size for source in missing.values()) + SLACK + spare
    if missing and need > machine.free():
        beside = " beside a next kernel of NixOS" if spare else ""
        raise Problem(
            f"{machine.esp} has no room for {what}{beside}, {need} bytes with {machine.free()} free"
        )
    for name, source in missing.items():
        copy(source, machine.files / name)
        present.add(name)


def intact(path):
    """Whether a file is there with the contents that its name says."""
    try:
        return path.name.startswith(digest(path.read_bytes())[:32])
    except FileNotFoundError:
        return False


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
    selected = (machine.variable(f"LoaderEntryDefault-{LOADER}") or b"").decode("utf-16-le", "replace")
    if re.match("epitaph-(?!nixos-)", selected):
        say(
            "the EFI variable LoaderEntryDefault starts an entry of Epitaph even after its boots"
            " failed. Remove it with `bootctl set-default \"\"`."
        )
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
        select(machine, preferred=entry)
        say(f"the next boot starts {entry}")
    elif machine.on_epitaph() and own_entries(machine):
        say("whether this machine counts boots is not known yet. Switch from NixOS, or confirm this boot first.")
    elif machine.set_oneshot(entry):
        say(f"the next boot starts {entry}, once, to see whether the firmware counts boots")
    else:
        say(f"cannot select {entry} for one boot. The machine starts NixOS.")


def options(machine):
    return machine.path("/proc/cmdline").read_text().split()


def own_entries(machine):
    """The entry that started Epitaph. There is none if Epitaph is alone, where
    the installer of NixOS wrote it."""
    line = options(machine)
    return [w.removeprefix("epitaph.entry=") for w in line if w.startswith("epitaph.entry=")]


def booted(machine):
    names = own_entries(machine)
    if not names:
        raise Problem("no entry of an installed system started this boot")
    return f"{names[-1]}.conf"


def confirm(machine, restarts=RESTARTS):
    """The boot is good: keeps it running, and allows the next one unless
    `restarts` boots before this one crashed."""
    # The system stays up even if the rest fails, which costs the next boot.
    machine.path("/proc/sys/kernel/epitaph_trial").write_text("0\n")
    entry = booted(machine)
    crashes = int(machine.read("crashes") or 0)
    # A shutdown takes this back.
    machine.write("crashes", crashes + 1)
    paths = named(machine, entry)
    if not paths:
        # A switch collects the entry of a generation that is gone, also while
        # its system runs. The entry that the switch chose has its own try.
        say(f"no generation has {entry} any more. The last switch chose what starts next.")
        return
    # systemd-boot took no try for a start by the kernel before this one.
    if machine.read("counts") is None and "epitaph.kexec" not in options(machine):
        counted = all(tries(path) == 0 for path in paths)
        machine.write("counts", "yes" if counted else "no")
        if is_left(machine):
            say("the last switch was to a system without Epitaph, so NixOS starts next.")
        elif counted and machine.read("chosen") == entry:
            select(machine, preferred=entry)
    if machine.read("counts") is None:
        say("whether this machine counts boots is not known yet, as the firmware did not start this one.")
    elif machine.read("counts") == "no":
        say("the firmware did not lower the count of this boot's entry. NixOS stays the default.")
    elif crashes >= restarts:
        # The kernel before this one started it, and left the try of its entry.
        if "epitaph.kexec" in options(machine):
            disarm(machine, entry)
        before = f" The last {crashes} boots crashed." if crashes else ""
        say(f"confirmed {entry}.{before} The next one starts NixOS, unless this one shuts down.")
    else:
        arm(machine, entry)
        say(f"confirmed {entry}")


def stop(machine):
    """The system shuts down in order."""
    if machine.path("/run/epitaph-failed").exists():
        # Its checks have failed for long. That is as good as a crash.
        return
    machine.write("crashes", 0)
    entry = booted(machine)
    if machine.read("counts") == "yes" and named(machine, entry):
        arm(machine, entry)


def seen(machine):
    """NixOS runs, and passed the checks of a boot."""
    system = os.readlink(machine.path("/run/booted-system"))
    own = installed(machine)
    last = fallback(machine, own)
    # A switch since the start has chosen already.
    if machine.path(SWITCHED).exists() or system not in own or (last and last.system == system):
        return
    # The old one is free to go once nothing starts it.
    select(machine, default=own[system]["id"])
    keep(machine, system, own[system])
    say(f"if a boot of Epitaph fails, the machine returns to {own[system].get('title', system)}")


def left(machine):
    """A switch on NixOS stopped the service that a system with Epitaph has. If
    the new one has no half for it, its installer has just made NixOS the
    default, but it knows nothing of an entry that is to start once."""
    chosen = machine.read("chosen")
    if chosen and machine.once() == chosen and is_left(machine):
        if not machine.set_oneshot(""):
            raise Problem(f"cannot take back that {chosen} starts next")
        say(f"{chosen} does not start next any more, as this system has no Epitaph")


def status(machine):
    own, conf = installed(machine), settings(machine)
    chosen = machine.read("chosen")
    paths = named(machine, chosen) if chosen else []
    left = sum(tries(path) or 0 for path in paths)
    system = os.readlink(machine.path("/run/booted-system"))
    if machine.on_epitaph():
        runs = f"Epitaph, {booted(machine)}"
        failed = chosen != booted(machine) and not left
    else:
        runs = own.get(system, {}).get("title", "NixOS")
        failed = not left
    title = next((l.removeprefix("title ") for p in paths for l in p.read_text().splitlines()), chosen)
    if chosen and machine.once() == chosen:
        outcome = "starts next, once"
    elif failed:
        outcome = "its boot failed, and it starts again after the next switch"
    elif conf.get("preferred") == chosen:
        outcome = "starts next"
    else:
        outcome = "is not selected"
    last = last_seen(machine) or {}
    print(f"runs:       {runs}")
    print(f"            {system}")
    print(f"installed:  {title}")
    print(f"            {outcome}")
    print(f"falls back: {last.get('title')}")
    print(f"            {last.get('system')}")
    print(f"firmware:   {COUNTS[machine.read('counts')]}")


def main(arguments):
    esp, action, *rest = arguments
    machine = Machine(esp)
    try:
        if action == "install":
            install(machine, *rest)
        else:
            actions = {"confirm": confirm, "stop": stop, "seen": seen, "left": left, "status": status}
            actions[action](machine, *map(int, rest))
    except (Problem, OSError) as error:
        say(error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
