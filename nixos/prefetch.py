"""Build the ordered file ranges for a compiled boot without running target code."""

from collections import defaultdict, deque
from functools import cache
import json
from pathlib import Path
import re
import shlex
import sys


def store_file(path):
    try:
        if path.is_relative_to("/nix/store"):
            path = path.resolve(strict=True)
            if path.is_relative_to("/nix/store") and path.is_file():
                return path
    except (OSError, RuntimeError, ValueError):
        pass
    return None


def expand(value, origin):
    return value.replace("${ORIGIN}", str(origin)).replace("$ORIGIN", str(origin))


def directories(value, origin):
    return [Path(expand(p, origin)) for p in value.split(":") if p]


@cache
def inspect(path):
    """Only the file-backed part of a segment needs I/O, including on stripped ELFs."""
    from elftools.common.exceptions import ELFError
    from elftools.elf.elffile import ELFFile

    loads, needed, rpath, runpath = [], [], [], None
    interpreter = None
    try:
        with path.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                return None
            for segment in ELFFile(f).iter_segments():
                kind = segment["p_type"]
                if kind == "PT_LOAD" and segment["p_filesz"]:
                    loads.append((segment["p_offset"], segment["p_filesz"]))
                elif kind == "PT_INTERP":
                    interpreter = store_file(Path(segment.get_interp_name()))
                elif kind == "PT_DYNAMIC":
                    for tag in segment.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED":
                            needed.append(expand(tag.needed, path.parent))
                        elif tag.entry.d_tag == "DT_RPATH":
                            rpath = directories(tag.rpath, path.parent)
                        elif tag.entry.d_tag == "DT_RUNPATH":
                            runpath = directories(tag.runpath, path.parent)
    except (OSError, ELFError, UnicodeError):
        return None
    return loads, interpreter, needed, rpath, runpath


def resolve(name, search):
    if "/" in name:
        return store_file(Path(name))
    return next((p for d in search if (p := store_file(d / name))), None)


def closure(program):
    # One loader namespace per executable. Keep the first resolution of a
    # name, but don't let it affect the next executable's library versions.
    queue = deque([(program, [])])
    seen, names = set(), set()
    while queue:
        path, inherited = queue.popleft()
        if path in seen or not (elf := inspect(path)):
            continue
        seen.add(path)
        loads, interpreter, needed, rpath, runpath = elf
        yield path, loads
        if interpreter:
            queue.append((interpreter, []))
        if runpath is None:
            inherited = rpath + inherited
        search = inherited if runpath is None else runpath
        for name in needed:
            if name not in names and (library := resolve(name, search)):
                names.add(name)
                queue.append((library, inherited))


def contents(entry):
    return entry[1] if isinstance(entry, list) else entry


def template_of(name):
    return re.sub(r"@.+\.", "@.", name)


def settings(tree, name):
    template = template_of(name)
    parts = [tree.get(name, tree.get(template))]
    for unit in dict.fromkeys([template, name]):
        dropins = contents(tree.get(unit + ".d")) or {}
        parts.extend(dropins[k] for k in sorted(dropins) if k.endswith(".conf"))
    result = defaultdict(list)
    for part in parts:
        text = contents(part) or ""
        for line in text.replace("\\\n", " ").splitlines():
            key, sep, value = line.partition("=")
            if sep:
                key, value = key.strip(), value.strip()
                if value:
                    result[key].append(value)
                else:
                    result[key].clear()
    return result


EARLY = ["local-fs.target", "systemd-tmpfiles-setup.service",
         "systemd-sysctl.service", "systemd-modules-load.service"]


def order(tree, barriers, completed=()):
    """Follow pull-in edges first. Before and After only order installed jobs."""
    def alias(name):
        link = tree.get(name, tree.get(template_of(name)))
        if isinstance(link, list) and "/" not in link[0]:
            if "@." in link[0] and "@" in name:
                return link[0].split("@")[0] + "@" + name.split("@", 1)[1]
            return link[0]
        return name

    units, after, targets = {}, defaultdict(set), {}
    pending = deque(["default.target"])
    while pending:
        name = pending.popleft()
        if name in units or name in completed:
            continue
        if name not in tree and template_of(name) not in tree:
            continue
        unit = units[name] = settings(tree, name)

        def words(*keys):
            return [alias(word) for key in keys for value in unit[key] for word in value.split()]

        pulls = words("Wants", "Requires", "BindsTo", "Upholds", "Sockets")
        for suffix in (".wants", ".requires"):
            pulls.extend(map(alias, contents(tree.get(name + suffix)) or {}))
        # The fstab generator adds swap units at runtime. NixOS attaches
        # their preparation services through the store's wants directories.
        if name == "swap.target":
            for directory in tree:
                if directory.endswith((".swap.wants", ".swap.requires")):
                    pulls.extend(contents(tree[directory]) or {})
        if name == "default.target" and alias(name) != name:
            pulls.append(alias(name))
        after[name].update(words("After", "Sockets"))
        for other in words("Before"):
            after[other].add(name)
        defaults = (unit["DefaultDependencies"] or ["yes"])[-1].lower()
        if defaults not in ("no", "false", "0", "off"):
            if name.endswith((".service", ".socket", ".timer", ".path")):
                if barriers == "systemd" or unit["X-Epitaph-DefaultBarriers"]:
                    pulls.append("sysinit.target")
                    after[name].add("sysinit.target")
                    if name.endswith(".service"):
                        after[name].add("basic.target")
                else:
                    after[name].update(EARLY)
            if name.endswith(".target"):
                targets[name] = pulls
        pending.extend(pulls)

    # Keep explicit ordering for services which start after their target.
    for target, pulls in targets.items():
        for other in pulls:
            if other in units and target not in after[other]:
                after[target].add(other)

    # Prefer peers with downstream jobs, then preserve discovery order.
    while units:
        ready = [name for name in units if after[name].isdisjoint(units)]
        ready.sort(key=lambda n: -sum(n in after[other] for other in units))
        for name in ready or list(units):
            yield name, units.pop(name)


def service_programs(tree, name):
    """The steps that replace each script of the unit, by the value of its
    Exec key. See unit_scripts.py."""
    directory = contents(tree.get(".epitaph-programs")) or {}
    files = contents(directory.get(name, directory.get(template_of(name)))) or {}
    steps = {}
    for file in files.values():
        _, fragment, line, _, program, *_ = json.loads(contents(file))
        text = "\n".join(fragment.split("\n")[line - 1:]).replace("\\\n", " ")
        steps[text.split("\n")[0].partition("=")[2].strip()] = program
    return steps


def commands(steps, conditional):
    """What the steps always run. The commands inside other steps, such as
    the branches of a condition, go to conditional."""
    def is_command(step):
        return (len(step) > 2 and step[0] in ("run", "ignore", "try", "exec", "try-exec")
                and isinstance(step[1], str) and step[1].startswith("/nix/store/"))

    def inside(step):
        if isinstance(step, list):
            if is_command(step):
                yield Path(step[1])
            else:
                for part in step:
                    yield from inside(part)

    for step in steps:
        if is_command(step):
            yield Path(step[1])
        else:
            conditional.extend(inside(step))


def programs(system, unit, compiled, scripts):
    if unit["PAMName"]:
        yield system / "etc/epitaph/pam"
    search = [Path(d) for value in unit["ExecSearchPath"] for d in value.split(":")]
    search = search or [system / "systemd/bin", system / "sw/bin"]
    env = search
    for value in unit["Environment"]:
        if value.strip('"').startswith("PATH="):
            env = list(map(Path, value.strip('"')[5:].split(":")))
    for key in ("ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost"):
        for value in unit[key]:
            if value in compiled:
                yield from commands(compiled[value], scripts)
                continue
            try:
                words = shlex.split(value)
            except ValueError:
                continue
            if not words or not words[0]:
                continue
            name = words[0].lstrip("-+!@:")
            name = name.replace("/run/current-system/", str(system) + "/")
            path = resolve(name, search)
            if not path:
                continue
            if inspect(path):
                yield path
                continue
            # NixOS leaves scripts with control flow intact. Look up their
            # shebang and literal command names without evaluating the shell.
            with path.open("rb") as script:
                line = script.readline(256)
                if not line.startswith(b"#!"):
                    continue
                header = line[2:].split()
                if not header or not (shell := store_file(Path(header[0].decode(errors="replace")))):
                    continue
                scripts.append(shell)
                if shell.name in ("sh", "bash"):
                    body = script.read(65536).decode(errors="replace")
                    for cmd in re.findall(r"(?:^\s*|\$\()(?:exec )?([\w./+-]+)", body, re.M):
                        if helper := resolve(cmd, env):
                            scripts.append(helper)


def wrapper_programs(plan):
    for entry in plan["volatile"]:
        if entry["op"] == "copy":
            yield Path(entry["source"])


def unit_programs(system, plan, barriers):
    _, _, tree = json.loads((system / "epitaph-units").read_text())
    completed = set()
    if plan.get("sysctl") is not None:
        completed.add("systemd-sysctl.service")
    if plan["tmpfiles"] and not plan["tmpfiles"]["residual"]:
        completed.update(f"systemd-tmpfiles-setup{suffix}.service"
                         for suffix in ("", "-dev", "-dev-early"))
    scripts = []
    for name, unit in order(tree, barriers, completed):
        if not any("multi-user.target" in value.split() for value in unit["After"]):
            yield from programs(system, unit, service_programs(tree, name), scripts)
    # Give definite Exec commands the budget first. Shell helpers can be
    # conditional, and opening an interpreter during activation is observable.
    yield from scripts


def emit(roots, seen):
    for root in roots:
        if program := store_file(root):
            for path, ranges in closure(program):
                if path in seen or not ranges or any(c.isspace() for c in str(path)):
                    continue
                seen.add(path)
                print(path, *(f"{offset}:{size}" for offset, size in ranges))


if __name__ == "__main__":
    system = Path(sys.argv[1])
    with (system / "epitaph-activation").open() as manifest:
        next(manifest)
        plan = json.load(manifest)
    seen = set()
    print("v1", system)
    emit(wrapper_programs(plan), seen)
    print("units")
    emit([system / "epitaph-firewall/nft"], seen)
    emit(unit_programs(system, plan, sys.argv[2]), seen)
