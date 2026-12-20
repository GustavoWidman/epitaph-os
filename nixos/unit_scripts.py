"""Replace literal makeJobScript wrappers in a compiled system unit tree."""

from collections import defaultdict
from pathlib import Path
import re
import shlex
import sys


PHASES = {
    "ExecStartPre": "pre-start", "ExecStart": "start", "ExecStartPost": "post-start",
    "ExecReload": "reload", "ExecStop": "pre-stop", "ExecStopPost": "post-stop",
}
HEADERS = (
    "set -e\n\n",
    'set -o errexit\nset -o nounset\nset -o pipefail\n\nexport PATH="$PATH"\n\n',
)
KEYWORDS = set("""
    if then elif else fi case esac for select while until do done in function time coproc
""".split())
BUILTINS = set("""
    . : [ alias bg bind break builtin caller cd command compgen complete compopt
    continue declare dirs disown echo enable eval exec exit export false fc fg
    getopts hash help history jobs kill let local logout mapfile popd printf pushd
    pwd read readarray readonly return set shift shopt source suspend test times
    trap true type typeset ulimit umask unalias unset wait
""".split())


class Keep(Exception):
    """The original script is needed."""


def commands(text, shell):
    for header in HEADERS:
        prefix = f"#!{shell}\n{header}"
        if text.startswith(prefix):
            break
    else:
        raise Keep("unrecognized makeJobScript header")

    # Keep quote boundaries. A shell word splitter would lose the distinction
    # between a literal dollar sign and a parameter, or a quoted and a bare ';'.
    for number, line in enumerate(text[len(prefix):].split("\n"), prefix.count("\n") + 1):
        def refuse(reason):
            raise Keep(f"{reason} at line {number}")

        words = []
        line = line.lstrip(" \t")
        while line and not line.startswith("#"):
            if line.startswith(";"):
                if not words:
                    refuse("empty command")
                yield number, words
                words = []
                line = line[1:].lstrip(" \t")
                continue
            if not words and re.match(r"[a-zA-Z_][a-zA-Z_0-9]*\+?=", line):
                refuse("assignment")
            if line[0] in "'\"":
                quote = line[0]
                word, end, line = line[1:].partition(quote)
                if not end:
                    refuse("unterminated quote")
                if quote == '"' and re.search(r"[$`\\!]", word):
                    refuse("expansion or escape in double quotes")
                if line and line[0] not in " \t;":
                    refuse("joined words")
            else:
                word = re.match(r"[^ \t;]+", line)[0]
                line = line[len(word):]
                for char, reason in (
                    ("$", "parameter expansion"), ("`", "command substitution"),
                    ("<>", "redirection"), ("|&", "pipeline or control operator"),
                    ("()", "subshell or function"), ("*?[]", "glob"), ("{}", "brace expansion"),
                    ("~", "tilde expansion"), ("!", "negation"), ("\\", "backslash"),
                    ("'\"", "joined words"),
                ):
                    if any(c in word for c in char):
                        refuse(reason)
            if any(ord(c) < 32 and c != "\t" for c in word):
                refuse("control character")
            if not words and word in KEYWORDS:
                refuse(f"keyword {word}")
            words.append(word)
            line = line.lstrip(" \t")
        if words:
            yield number, words


def search_path(settings):
    for key in ("EnvironmentFile", "UnsetEnvironment", "PAMName"):
        if settings.get(key):
            raise Keep(f"{key}= may change PATH")
    path = None
    for key in ("PassEnvironment", "Environment"):
        for value in settings.get(key, []):
            # NixOS quotes each assignment. Refuse escapes and specifiers
            # rather than guessing how a different environment would parse.
            if "\\" in value or "%" in value:
                raise Keep(f"dynamic {key}=")
            try:
                words = shlex.split(value)
            except ValueError:
                raise Keep(f"invalid {key}=")
            if key == "PassEnvironment":
                if "PATH" in words:
                    raise Keep("PassEnvironment= may change PATH")
                continue
            for word in words:
                if word.startswith("PATH="):
                    path = word[5:]
    if path is None:
        raise Keep("no unit PATH")
    return path.split(":")


class Closure:
    def __init__(self, roots):
        self.roots = set(map(Path, roots))

    def contains(self, path):
        return ".." not in path.parts and any(p in self.roots for p in (path, *path.parents))

    def executable(self, path):
        try:
            target = path.resolve()
            if not self.contains(target):
                raise Keep("link outside closure")
            return target.is_file() and bool(target.stat().st_mode & 0o111)
        except (OSError, RuntimeError, ValueError):
            raise Keep("unreadable executable")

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


def convert(text, shell, closure, settings, key, flags):
    for directive in ("Environment", "PassEnvironment"):
        if any(re.search(r"\b(BASH_ENV|BASHOPTS|SHELLOPTS|BASH_FUNC_)", value)
               for value in settings.get(directive, [])):
            raise Keep("custom shell environment")
    result = []
    final_exec = None
    for number, words in commands(text, shell):
        if final_exec:
            raise Keep(f"non-final exec at line {final_exec}")
        name, *args = words
        if name in ("true", ":"):
            continue
        if name == "exec":
            if not args or args[0].startswith("-"):
                raise Keep(f"unsupported exec at line {number}")
            final_exec = number
            name, *args = args
        if name in BUILTINS or name in KEYWORDS:
            raise Keep(f"builtin or keyword {name} at line {number}")
        path = closure.resolve(name, settings)
        if "$" in path:
            raise Keep("dollar in executable path")
        # Bash passes the spelling used in the script as argv[0], including
        # when it looked up a bare command in PATH.
        prefixes = flags
        if "@" in flags or path != name:
            if "@" not in prefixes:
                prefixes += "@"
            args.insert(0, name)
        result.append(" ".join(quote(w, ":" in flags) for w in [prefixes + path, *args]))

    if len(result) > 1 and ("-" in flags or settings.get("SuccessExitStatus")):
        raise Keep("failure could continue a set -e script")
    if key == "ExecStart" and len(result) != 1 and settings.get("Type") != ["oneshot"]:
        raise Keep("Type=oneshot required without exactly one start")
    if key == "ExecStart" and result and not (final_exec and len(result) == 1):
        if settings.get("KillMode", ["control-group"]) != ["control-group"]:
            raise Keep("KillMode depends on the shell PID")
        if settings.get("Type", ["simple"]) not in (["oneshot"], ["simple"], ["exec"]):
            raise Keep("service type depends on the shell PID")
    return result


def wrapper(value, phase, closure):
    match = re.fullmatch(r"([-+!@:]*)(/\S+-unit-script-([^/\s]+)/bin/\3)(.*)", value)
    if not match:
        raise Keep("unrecognized wrapper invocation")
    flags, program, name, tail = match.groups()
    path = Path(program)
    if not name.endswith("-" + phase) or path.parent.parent not in closure.roots:
        raise Keep("unrecognized wrapper path")
    if tail and not ("@" in flags and re.fullmatch(r"\s+[\w./-]+", tail)):
        raise Keep("wrapper arguments")
    if "@" in flags and not tail:
        raise Keep("missing argv[0]")
    if not closure.executable(path):
        raise Keep("missing wrapper")
    return flags, path.read_bytes().decode()


def rewrite(text, shell, closure, noop, blocked=None):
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
        if key in PHASES and "-unit-script-" in value:
            wrappers[index] = key, value

    kept = []
    empty_start = None
    for index, (key, value) in wrappers.items():
        try:
            if blocked:
                raise Keep(blocked)
            flags, script = wrapper(value, PHASES[key], closure)
            result = convert(script, shell, closure, settings, key, flags)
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
        if b"-unit-script-" not in data:
            continue
        name = path.stem if path.suffix == ".service" else path.parent.name.removesuffix(".service.d")
        # A drop-in can change Type, PATH or which commands are reset.
        blocked = None
        if (path.suffix == ".conf" or (root / "service.d").exists()
                or (root / f"{name}.service.d").exists()
                or any((root / f"{name[:i + 1]}.service.d").exists()
                       for i, c in enumerate(name) if c in "-@")):
            blocked = "unit has drop-ins"
        text = data.decode("utf-8", "surrogateescape")
        updated, kept = rewrite(text, shell, closure, noop, blocked)
        for phase, reason in kept:
            print(f"{name} {phase}: {reason}", file=report)
        if updated != text:
            path.unlink()
            path.write_bytes(updated.encode("utf-8", "surrogateescape"))


if __name__ == "__main__":
    root, shell, paths, noop, report = sys.argv[1:]
    with open(report, "w") as output:
        compile_units(Path(root), shell, Closure(Path(paths).read_text().splitlines()), noop, output)
