"""Compile the shell scripts of services to programs beside their units."""

from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from functools import lru_cache
import json
import multiprocessing
import os
from pathlib import Path
import re
import shlex
import sys

from job_script import INHERITED, Branch, Keep, evaluate
from iptables_rules import VERSION
from service_batches import CONTROLS, batches, changes_iptables
from service_program import bounded, compile_program


PHASES = {
    "ExecStartPre": "pre-start", "ExecStart": "start", "ExecStartPost": "post-start",
    "ExecReload": "reload", "ExecStop": "pre-stop", "ExecStopPost": "post-stop",
}

DIRECTORIES = {
    "RUNTIME_DIRECTORY": ("RuntimeDirectory", "/run"),
    "STATE_DIRECTORY": ("StateDirectory", "/var/lib"),
    "CACHE_DIRECTORY": ("CacheDirectory", "/var/cache"),
    "LOGS_DIRECTORY": ("LogsDirectory", "/var/log"),
    "CONFIGURATION_DIRECTORY": ("ConfigurationDirectory", "/etc"),
}


@lru_cache(maxsize=None)
def split(value):
    return tuple(shlex.split(value))


def setting_words(settings, key):
    for value in settings.get(key, []):
        # Both managers split the quoted assignments NixOS emits alike.
        # Escapes and unit specifiers require their own expansion rules.
        if "\\" in value or "%" in value:
            raise Keep(f"dynamic {key}=")
        try:
            yield from split(value)
        except ValueError:
            raise Keep(f"invalid {key}=")


def unit_value(settings, name):
    for key in ("EnvironmentFile", "PAMName"):
        if settings.get(key):
            raise Keep(f"{key}= may change {name}")
    if any(word.partition("=")[0] == name for word in setting_words(settings, "UnsetEnvironment")):
        raise Keep(f"UnsetEnvironment= may change {name}")
    if name in setting_words(settings, "PassEnvironment"):
        raise Keep(f"PassEnvironment= may change {name}")
    value = None
    for word in setting_words(settings, "Environment"):
        if word.startswith(name + "="):
            value = word[len(name) + 1:]
    # Environment= overrides the directory variables in both managers.
    if value is not None or name not in DIRECTORIES:
        return value
    key, root = DIRECTORIES[name]
    paths = set()
    for path in setting_words(settings, key):
        parts = path.split("/")
        if (parts[0] == "private" or ":" in path
                or any(part in ("", ".", "..") for part in parts)):
            raise Keep(f"unsupported {key}=")
        paths.add(tuple(parts))
    if paths:
        # Like Directories::settle and systemd's exec_directory_sort.
        return ":".join(root + "/" + "/".join(parts) for parts in sorted(paths))


def search_path(settings):
    path = unit_value(settings, "PATH")
    if path is None:
        raise Keep("no unit PATH")
    return path.split(":")


def closure_paths(graph):
    """The paths of a closure as exportReferencesGraph lists them: each with
    its deriver and with the number of its references before those."""
    lines = iter(graph.splitlines())
    for path in lines:
        yield path
        next(lines)
        for _ in range(int(next(lines))):
            next(lines)


class Closure:
    formats = (b"\x7fELF", b"#!")

    def __init__(self, roots, coreutils=None):
        self.coreutils = coreutils
        self.roots = set(map(Path, roots))

    def contains(self, path):
        return ".." not in path.parts and any(p in self.roots for p in (path, *path.parents))

    def read(self, path):
        """The text of a file which the script sources."""
        try:
            path = Path(path)
            if not self.contains(path) or not self.contains(path.resolve()) or not path.is_file():
                raise Keep("source of a file outside the closure")
            return path.read_text(newline="")
        except (OSError, ValueError):
            raise Keep("unreadable sourced file")

    def executable(self, path):
        try:
            target = path.resolve()
            if not self.contains(target):
                raise Keep("link outside closure")
            if not target.is_file() or not target.stat().st_mode & 0o111:
                return False
            # Bash interprets a plain executable text file on ENOEXEC.
            # It would never look for a second match later in PATH.
            with target.open("rb") as file:
                if not file.read(4).startswith(self.formats):
                    raise Keep("executable needs the shell")
            return True
        except (OSError, RuntimeError, ValueError):
            raise Keep("unreadable executable")

    def iptables(self, path):
        """Whether this is the nf_tables variant in the version that the
        compiler knows, along with its iptables-restore."""
        try:
            program, restore = Path(path).resolve(), Path(path + "-restore").resolve()
            return (program == restore and program.name == "xtables-nft-multi" and self.executable(program)
                    and program.parents[1].name.endswith(f"-iptables-{VERSION}"))
        except (OSError, RuntimeError, Keep):
            return False

    def resolve(self, name, settings):
        if "/" in name:
            path = Path(name)
            if not self.contains(path) or not self.executable(path):
                raise Keep("executable outside closure or missing")
            return name
        if not name or name in (".", ".."):
            raise Keep("invalid command name")
        for directory in search_path(settings):
            path = Path(directory) / name
            if not self.contains(path):
                raise Keep("non-store PATH entry before match")
            if self.executable(path):
                return str(path)
        raise Keep("command missing from PATH")


def lookup(closure, name, path, required):
    """Find a command in a search path which the script has set."""
    if not re.fullmatch(r"[\w/.:+=@-]*", path, re.ASCII):
        raise Keep("unusual search path")
    entries = path.split(":")
    if "/empty" in entries:
        # NixOS puts this path, which should not exist, in front.
        required["/empty"] = False
        entries = [entry for entry in entries if entry != "/empty"]
    return closure.resolve(name, {"Environment": ["PATH=" + ":".join(entries)]})


def convert(text, shell, closure, settings):
    required = {}

    def resolve(name, path=None):
        if path is not None and "/" not in name:
            return lookup(closure, name, path, required)
        if "/" in name:
            return closure.resolve(name, settings)
        try:
            unit_value(settings, "PATH")
        except Keep:
            # A file or session might replace PATH. Resolve against the
            # unit's own literal PATH and check it before the first step.
            fixed = {"Environment": [line for line in settings.get("Environment", [])
                                     if "%" not in line and "\\" not in line]}
            if (path := unit_value(fixed, "PATH")) is None:
                raise Keep("no unit PATH")
            required["PATH"] = path
            return closure.resolve(name, fixed)
        return closure.resolve(name, settings)

    def coreutils(name, path=None):
        path = Path(resolve(name, path))
        return closure.coreutils is not None and path == closure.coreutils / path.name

    def environment(name):
        return unit_value(settings, name)

    def steps(program):
        result = []
        for step in program:
            if isinstance(step, Branch):
                yes, no = steps(step.yes), steps(step.no)
                if step.test.negate:
                    yes, no = no, yes
                result.append(["if", step.test.op, step.test.path, yes, no])
            else:
                op = "exec" if step.replace else "ignore" if step.ignore_failure else "run"
                if step.argv[0] in (":", "echo"):
                    result.append([op, *step.argv, step.redirects])
                else:
                    path = resolve(step.argv[0])
                    command = [op, path, step.argv]
                    if step.redirects:
                        command.append(step.redirects)
                    result.append(command)
        return result

    try:
        evaluator = evaluate(text, shell, environment, coreutils)
        if evaluator.empty_arrays and evaluator.empty_arrays.difference(setting_words(settings, "UnsetEnvironment")):
            raise Keep("assignment may export an array")
    except Keep:
        def runtime_value(name, *, required_value=False):
            try:
                value = environment(name)
                if value is not None or name not in INHERITED:
                    return value
                required_value = False
            except Keep:
                # Includes specifiers and values that PAM, the manager or
                # an environment file may supply after the unit is loaded.
                pass
            # Bash makes up some of the names which the manager leaves out.
            if required_value or name in ("HOME", "PATH", "SHELL", "TERM"):
                required.setdefault(name, None)
            return [[name]]

        bindings, result = compile_program(text, shell, runtime_value, coreutils, resolve, closure.read)
    else:
        bindings, result = evaluator.variables, steps(evaluator.program)
    return (bindings, result, required) if required else (bindings, result)


def batched(program, closure, settings):
    """Apply constant iptables commands together, if there are enough."""
    bindings, steps, *checks = program

    def given(name):
        try:
            return unit_value(settings, name) is not None
        except Keep:
            # The manager looks for the variable before the first step.
            return False

    if any(map(given, CONTROLS)) or CONTROLS & bindings.keys() or changes_iptables(steps):
        return program
    try:
        result = batches(steps, closure.iptables, set())
        bounded(result)
    except Keep:
        return program
    if result == steps:
        return program
    return bindings, result, {**(checks[0] if checks else {}), **dict.fromkeys(sorted(CONTROLS), False)}


def module_script(value, shell, closure):
    """Whether this runs a script which a module has written to its own
    package, with errexit in the first line."""
    match = re.match(r"[-+!@:]*(/\S+-([^/\s]+)/bin/\2)(?!\S)", value)
    path = match and Path(match[1])
    if not path or path.parent.parent not in closure.roots:
        return False
    try:
        with path.open("rb") as file:
            return file.readline() == f"#! {shell} -e\n".encode()
    except OSError:
        return False


def wrapper(value, phase, closure):
    match = re.fullmatch(r"([-+!@:]*)(/\S+?(-unit-script)?-([^/\s]+)/bin/\4)(.*)", value)
    if not match:
        raise Keep("unrecognized wrapper invocation")
    flags, program, generated, name, tail = match.groups()
    path = Path(program)
    if generated and not name.endswith("-" + phase) or path.parent.parent not in closure.roots:
        raise Keep("unrecognized wrapper path")
    if tail and not ("@" in flags and re.fullmatch(r"\s+[\w./-]+", tail)):
        raise Keep("wrapper arguments")
    if "@" in flags and not tail:
        raise Keep("missing argv[0]")
    if not closure.executable(path):
        raise Keep("missing wrapper")
    return path.read_bytes().decode()


# The loader checks the complete fragment and the line of the wrapper.
# This also binds PATH and any environment values used during partial
# evaluation.
def encode(fragment, line, program):
    data = json.dumps([1, fragment, line, *program], ensure_ascii=False, separators=(",", ":"))
    if len(data.encode()) > 64 * 1024:
        raise Keep("oversized service program")
    return data


def compile_unit(text, shell, closure, blocked=None):
    """The programs for the scripts of a unit, by the line of each script,
    and the scripts that stay in Bash, with the reason."""
    # The loader counts line feeds alone.
    lines = text.split("\n")
    settings = defaultdict(list)
    wrappers = {}
    section = ""
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if line.endswith("\\"):
            blocked = "continued unit directive"
        if line.startswith("["):
            section = line
        if section != "[Service]" or "=" not in line:
            continue
        key, value = map(str.strip, line.split("=", 1))
        if value:
            settings[key].append(value)
        else:
            if key in PHASES and settings[key]:
                blocked = "command list reset"
            settings[key].clear()
        if key in PHASES and ("-unit-script-" in value or module_script(value, shell, closure)):
            wrappers[number] = key, value

    programs = {}
    kept = []
    for number, (key, value) in wrappers.items():
        try:
            if blocked:
                raise Keep(blocked)
            script = wrapper(value, PHASES[key], closure)
            program = convert(script, shell, closure, settings)
            data = None
            # The rules are there on a reload or a stop.
            if key.startswith("ExecStart"):
                try:
                    data = encode(text, number, batched(program, closure, settings))
                except Keep:
                    pass
            programs[number] = data or encode(text, number, program)
        except (OSError, UnicodeError):
            kept.append((PHASES[key], "unreadable wrapper"))
        except Keep as error:
            kept.append((PHASES[key], str(error)))
    return programs, kept


def prepare(*args):
    """Give a worker what is the same for all units."""
    global common
    common = args


def compile_text(unit):
    text, blocked = unit
    return compile_unit(text, *common, blocked)


def compile_units(source, root, shell, closure, report):
    """Put the programs for the units of source into root, a copy of it. A
    switch restarts a service whose unit has changed, so the units
    themselves stay as they are."""
    units = []
    # generateUnits links the fragments and makes relative aliases and
    # dependency links.
    fragments = sorted(source.glob("*.service")) + sorted(source.glob("*.service.d/*.conf"))
    for path in fragments:
        if path.is_symlink() and not path.readlink().is_absolute():
            continue
        if not closure.contains(path.resolve()) or not path.is_file():
            continue
        name = path.stem if path.suffix == ".service" else path.parent.name.removesuffix(".service.d")
        # A drop-in can change Type, PATH or which commands are reset.
        blocked = None
        if (path.suffix == ".conf" or (source / "service.d").exists()
                or (source / f"{name}.service.d").exists()
                or any((source / f"{name[:i + 1]}.service.d").exists()
                       for i, c in enumerate(name) if c in "-@")):
            blocked = "unit has drop-ins"
        data = path.read_bytes()
        try:
            data.decode()
        except UnicodeError:
            blocked = "unit is not UTF-8"
        units.append((path, name, data, blocked))

    # Nothing in one unit changes the programs of another.
    cores = int(os.environ.get("NIX_BUILD_CORES", 0)) or os.cpu_count()
    with ProcessPoolExecutor(min(cores, len(units)) or 1, multiprocessing.get_context("fork"),
                             prepare, (shell, closure)) as pool:
        results = list(pool.map(compile_text, [(data.decode("utf-8", "surrogateescape"), blocked)
                                               for _, _, data, blocked in units]))
    for (path, name, data, _), (programs, kept) in zip(units, results):
        if programs and (root / path.relative_to(source)).read_bytes() != data:
            programs = {}
            kept.append(("unit", "the copy differs from its source"))
        for phase, reason in kept:
            print(f"{name} {phase}: {reason}", file=report)
        directory = root / ".epitaph-programs" / path.name
        for number, program in programs.items():
            directory.mkdir(parents=True, exist_ok=True)
            (directory / f"{number}.json").write_text(program)


if __name__ == "__main__":
    source, root, shell, paths, coreutils, report = sys.argv[1:]
    with open(report, "w") as output:
        closure = Closure(closure_paths(Path(paths).read_text()), Path(coreutils))
        compile_units(Path(source), Path(root), shell, closure, output)
