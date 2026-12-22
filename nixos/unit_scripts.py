"""Replace the shell scripts of services in a compiled system unit tree."""

from collections import defaultdict
import json
from pathlib import Path
import re
import shlex
import sys

from job_script import INHERITED, Branch, Keep, SHELL_CONTROLS, evaluate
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


def setting_words(settings, key):
    for value in settings.get(key, []):
        # Both managers split the quoted assignments NixOS emits alike.
        # Escapes and unit specifiers require their own expansion rules.
        if "\\" in value or "%" in value:
            raise Keep(f"dynamic {key}=")
        try:
            yield from shlex.split(value)
        except ValueError:
            raise Keep(f"invalid {key}=")


def unit_value(settings, name, assigning=False):
    for key in ("EnvironmentFile", "PAMName"):
        if settings.get(key):
            raise Keep(f"{key}= may change {name}")
    unset = set(setting_words(settings, "UnsetEnvironment"))
    if assigning and name in unset:
        return None
    if any(word.partition("=")[0] == name for word in unset):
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


def quote(word, literal):
    # Specifiers are expanded even inside quotes. The ':' prefix disables
    # variable expansion, in which case doubling '$' would pass two dollars.
    word = word.replace("%", "%%")
    if not literal:
        word = word.replace("$", "$$")
    if re.fullmatch(r"[a-zA-Z0-9_./+=:@!-]+", word):
        return word
    return '"' + word.replace("\\", "\\\\").replace('"', '\\"').replace("\t", "\\t") + '"'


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


def convert(text, shell, closure, settings, key, flags, *, runtime=False):
    for directive in (() if runtime else ("Environment", "PassEnvironment")):
        for word in setting_words(settings, directive):
            name = word.partition("=")[0]
            if name in SHELL_CONTROLS or name.startswith(("BASH_FUNC_", "BASH_ARRAY_", "BASH_ASSOC_")):
                raise Keep("custom shell environment")

    required = {}

    def resolve(name, path=None):
        if path is not None and "/" not in name:
            return lookup(closure, name, path, required)
        if not runtime or "/" in name:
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

    def environment(name, assigning=False):
        return unit_value(settings, name, assigning)

    if not runtime:
        evaluator = evaluate(text, shell, environment, coreutils)
        return lower(evaluator.program, closure, settings, key, flags)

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
        evaluator = evaluate(text, shell, environment, coreutils, True)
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


def lower(program, closure, settings, key, flags):
    result = []
    for run in program:
        # Even an ordinary assignment keeps the export attribute if the
        # manager supplied a variable of the same name. Exec directives
        # cannot express that conditional environment change. Only a bare
        # name in UnsetEnvironment= guarantees its absence for the wrapper.
        if run.assigned:
            possible = run.assigned.difference(setting_words(settings, "UnsetEnvironment"))
            if possible:
                raise Keep(f"assignment may export {min(possible)} at line {run.line}")
        name, *args = run.argv
        path = closure.resolve(name, settings)
        if "$" in path:
            raise Keep("dollar in executable path")
        # Bash passes the spelling used in the script as argv[0], including
        # when it looked up a bare command in PATH.
        prefixes = "-" + flags if run.ignore_failure and "-" not in flags else flags
        if "@" in flags or path != name:
            if "@" not in prefixes:
                prefixes += "@"
            args.insert(0, name)
        result.append(" ".join(quote(w, ":" in flags) for w in [prefixes + path, *args]))

    if len(result) > 1 and ("-" in flags or settings.get("SuccessExitStatus")):
        raise Keep("failure could continue a set -e script")
    if key == "ExecStart" and len(result) != 1 and settings.get("Type") != ["oneshot"]:
        raise Keep("Type=oneshot required without exactly one start")
    if key == "ExecStart" and result and not (len(program) == 1 and program[0].replace):
        if settings.get("KillMode", ["control-group"]) != ["control-group"]:
            raise Keep("KillMode depends on the shell PID")
        if settings.get("Type", ["simple"]) not in (["oneshot"], ["simple"], ["exec"]):
            raise Keep("service type depends on the shell PID")
    return result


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
    return flags, path.read_bytes().decode()


# The loader checks the complete installed fragment, including the path of
# the program and the exact position of its wrapper. This also binds PATH
# and any environment values used during partial evaluation.
def encode(fragment, line, program):
    data = json.dumps([1, fragment, line, *program], ensure_ascii=False, separators=(",", ":"))
    if len(data.encode()) > 64 * 1024:
        raise Keep("oversized service program")
    return data


def rewrite(text, shell, closure, noop, blocked=None, programs=None):
    lines = text.splitlines(keepends=True)
    settings = defaultdict(list)
    wrappers = {}
    section = ""
    for index, line in enumerate(lines):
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
            wrappers[index] = key, value

    pending = {}
    kept = []
    empty_start = None
    for index, (key, value) in wrappers.items():
        try:
            if blocked:
                raise Keep(blocked)
            flags, script = wrapper(value, PHASES[key], closure)
            try:
                result = convert(script, shell, closure, settings, key, flags)
            except Keep as direct:
                if programs is None:
                    raise
                program = convert(script, shell, closure, settings, key, flags, runtime=True)
                if not any(program):
                    raise direct
                pending[index] = programs / f"{index}.json", program
                continue
            # A process for each command takes longer than a batch.
            if programs and key.startswith("ExecStart") and sum("/iptables" in c or "/ip6tables" in c for c in result) > 2:
                try:
                    program = convert(script, shell, closure, settings, key, flags, runtime=True)
                    if batched(program, closure, settings) is not program:
                        pending[index] = programs / f"{index}.json", program
                        continue
                except Keep:
                    pass
            if not result:
                settings[key].remove(value)
                if key == "ExecStart":
                    empty_start = index, flags
            lines[index] = "".join(f"{key}={command}\n" for command in result)
        except (OSError, UnicodeError):
            kept.append((PHASES[key], "unreadable wrapper"))
        except Keep as error:
            kept.append((PHASES[key], str(error)))

    # Both managers reject a service with neither a start nor a stop.
    # A stop alone is valid only for oneshots that remain active.
    if empty_start:
        index, flags = empty_start
        stop_only = (settings["Type"] == ["oneshot"]
                     and settings["RemainAfterExit"] in (["yes"], ["true"], ["1"])
                     and settings["ExecStop"])
        if not stop_only and not settings["ExecStart"]:
            argv0 = " true" if "@" in flags else ""
            lines[index] = f"ExecStart={flags}{noop}{argv0}\n"
    if pending:
        updated = lines.copy()
        positions = {}
        line = 1
        for index, original in enumerate(lines):
            if index in pending:
                # Relative to the directory of the units. With its store path a
                # change to any unit would change this one too, and a switch
                # would restart it.
                path = "/".join(pending[index][0].parts[-3:])
                positions[index] = line
                updated[index] = original.rstrip("\n") + f"\nX-Epitaph-Program={path}\n"
            line += updated[index].count("\n")
        fragment = "".join(updated)
        try:
            for index, (path, program) in pending.items():
                try:
                    # The rules are there on a reload or a stop.
                    start = wrappers[index][0].startswith("ExecStart")
                    data = encode(fragment, positions[index],
                                  batched(program, closure, settings) if start else program)
                except Keep:
                    data = encode(fragment, positions[index], program)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(data)
            return fragment, kept
        except (OSError, UnicodeError, Keep) as error:
            for index in pending:
                kept.append((PHASES[wrappers[index][0]], str(error)))
    return "".join(lines), kept


def compile_units(root, shell, closure, noop, report):
    # generateUnits links the fragments and makes relative aliases and
    # dependency links. Replace just the fragment, never its store target.
    fragments = sorted(root.glob("*.service")) + sorted(root.glob("*.service.d/*.conf"))
    for path in fragments:
        if path.is_symlink() and not path.readlink().is_absolute():
            continue
        if not closure.contains(path.resolve()) or not path.is_file():
            continue
        data = path.read_bytes()
        name = path.stem if path.suffix == ".service" else path.parent.name.removesuffix(".service.d")
        # A drop-in can change Type, PATH or which commands are reset.
        blocked = None
        if (path.suffix == ".conf" or (root / "service.d").exists()
                or (root / f"{name}.service.d").exists()
                or any((root / f"{name[:i + 1]}.service.d").exists()
                       for i, c in enumerate(name) if c in "-@")):
            blocked = "unit has drop-ins"
        text = data.decode("utf-8", "surrogateescape")
        programs = root / ".epitaph-programs" / path.name
        updated, kept = rewrite(text, shell, closure, noop, blocked, programs)
        for phase, reason in kept:
            print(f"{name} {phase}: {reason}", file=report)
        if updated != text:
            path.unlink()
            path.write_bytes(updated.encode("utf-8", "surrogateescape"))


if __name__ == "__main__":
    root, shell, paths, noop, report = sys.argv[1:]
    with open(report, "w") as output:
        closure = Closure(Path(paths).read_text().splitlines(), Path(noop).parent)
        compile_units(Path(root), shell, closure, noop, output)
