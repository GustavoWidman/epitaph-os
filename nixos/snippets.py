"""Find intervals that have to share one invocation of the activation shell."""

from dataclasses import dataclass, field
import json
import re
import subprocess


@dataclass
class Effects:
    reads: set = field(default_factory=set)
    writes: set = field(default_factory=set)
    unknown_read: str = ""
    unknown_write: str = ""
    function_write: bool = False
    ambient: str = ""
    previous: str = ""
    whole: str = ""


SIMPLE = set("File CallExpr Lit DblQuoted SglQuoted ParamExp IfClause BinaryCmd "
             "Block CmdSubst Subshell FuncDecl WhileClause ForClause WordIter "
             "TestClause UnaryTest BinaryTest ParenTest Word".split())
AMBIENT = set("set shopt trap cd pushd popd umask export exec exit return alias unalias "
              "enable hash shift ulimit bind complete logout suspend disown history fc".split())
DYNAMIC = set("eval source . builtin command".split())
WRITERS = set("read readarray mapfile getopts unset let".split())
READERS = set("type compgen compopt caller dirs wait jobs times".split())
# The prologue and wrapper supply these on every entry. Assignments to
# the exported environment, expansion controls or footer inputs, however,
# can change commands even without an explicit parameter expansion.
PROLOGUE = set("PATH HOME systemConfig i _localstatus".split())
AMBIENT_VARS = set("PATH HOME IFS CDPATH GLOBIGNORE PWD OLDPWD SHELLOPTS BASHOPTS "
                   "LANG PS4 systemConfig _status".split())


def literal(word):
    parts = word.get("Parts", [])
    if len(parts) == 1 and parts[0]["Type"] == "Lit":
        return parts[0]["Value"]
    return ""


def parse_bash(text):
    return subprocess.run(["shfmt", "-ln", "bash", "--to-json"], input=text,
                          text=True, capture_output=True)


def effects(text, native=None):
    result = parse_bash(text)
    if result.returncode:
        return Effects(whole="Bash syntax outside the parser")
    state = Effects()
    # The native contracts cover the generated mounts.sh calls and the
    # arithmetic, array and loop variables in agenix. Never apply these to
    # a snippet with additional definitions.
    mounts = native == "specialfs"
    age = native in ("agenixNewGeneration", "agenixInstall", "agenixChown")
    if age:
        state.reads.add("_agenix_generation")
        if native != "agenixChown":
            state.writes.add("_agenix_generation")

    def variable(name, write=False, first=False):
        # Every simple command replaces these, including assignments.
        # Only an expansion before the first one can observe the caller.
        if name in ("_", "?", "PIPESTATUS"):
            if first and not write:
                state.previous = "initial $" + name
            return
        if name == "_localstatus":
            return
        if name in ("0", "BASH_SOURCE", "LINENO", "BASH_LINENO", "_status"):
            state.whole = "activation script position or status " + name
        if write and (name in AMBIENT_VARS or name.startswith("LC_")):
            if not (age and name == "LANG"):
                state.ambient = "assignment to " + name
        if name in ("RANDOM", "BASHPID", "$", "SECONDS"):
            # Reading RANDOM advances it. Repeated observations of the
            # shell identity and elapsed time also need the same process.
            state.writes.add(name)
        (state.writes if write else state.reads).add(name)

    def call(args):
        command = literal(args[0])
        state.reads.add("function " + command)
        if mounts and command == "source" and len(args) == 2 and literal(args[1]).startswith("/nix/store/"):
            return
        if command in DYNAMIC or not re.fullmatch(r"[-a-zA-Z0-9_./+:\\[]+", command):
            # Code run in the caller can inspect bindings, define functions
            # and change options or traps for the remainder of activation.
            state.unknown_read = state.unknown_write = state.ambient = command or "computed command"
        elif command in AMBIENT:
            state.ambient = command
            if command == "trap" or (command == "set" and len(args) == 1):
                state.unknown_read = command
        elif command in WRITERS:
            state.unknown_write = command
            if command == "unset":
                state.function_write = True
            if command in ("let", "unset", "getopts"):
                state.unknown_read = command
        elif command in READERS:
            state.unknown_read = command
        elif command in ("test", "[") and any(literal(arg) in ("-v", "-R") for arg in args[1:]):
            state.unknown_read = "variable test"
        elif command == "printf" and len(args) > 1:
            parts = args[1]["Parts"]
            fmt = parts[0].get("Value", "") if len(parts) == 1 else ""
            if not fmt or fmt.startswith("-v"):
                state.unknown_write = "possible printf assignment"

    def declaration(node, first):
        variant = node["Variant"]["Value"]
        args = node.get("Args", [])
        if variant == "export" or any("x" in literal(arg.get("Value", {}))
                                      for arg in args if arg.get("Naked")):
            state.ambient = variant
        # shfmt gives both NAME and NAME=value a Name. Options and
        # computed names are words instead. The normal walk below still
        # visits expansions and command substitutions on the right.
        named = False
        if variant in ("export", "local", "declare"):
            for arg in args:
                if not named and arg.get("Naked") and literal(arg.get("Value", {})) in (
                        "--", "-x", "-g"):
                    continue
                if "Name" not in arg or "Index" in arg or "Array" in arg:
                    break
                name = arg["Name"]["Value"]
                if arg.get("Naked") or arg.get("Append"):
                    variable(name, first=first)
                variable(name, write=True)
                named = True
            else:
                if named:
                    return
        # Listing bindings, namerefs and other unmodelled attributes
        # can inspect or affect variables other than the written name.
        state.unknown_read = state.unknown_write = variant

    def visit(node, first=True):
        nonlocal state
        if isinstance(node, list):
            for item in node:
                visit(item, first)
                if isinstance(item, dict) and item.get("Cmd", {}).get("Type") == "CallExpr":
                    first = False
            return
        if not isinstance(node, dict):
            return
        kind = node.get("Type")
        if kind in ("Subshell", "CmdSubst"):
            # The child inherits the caller's bindings, but changes to
            # them and commands like exit stay in the child.
            parent, state = state, Effects()
            visit(node.get("Stmts", []), first)
            parent.reads.update(state.reads)
            for attr in ("unknown_read", "previous", "whole"):
                if reason := getattr(state, attr):
                    setattr(parent, attr, reason)
            state = parent
            return
        if node.get("Background") or node.get("Coprocess"):
            state.ambient = "background command"
        if "N" in node and node["N"].get("Value", "").startswith("{"):
            state.ambient = "persistent file descriptor"
        if kind == "ParamExp":
            if any(key in node for key in ("Excl", "Slice", "Names")) or (
                    "Index" in node and not age):
                state.unknown_read = "indirect or complex parameter expansion"
            name = node["Param"]["Value"]
            variable(name, first=first)
            if node.get("Exp", {}).get("Op") in ("=", ":="):
                variable(name, write=True)
        elif kind == "FuncDecl":
            name = node["Name"]["Value"]
            if name in ("printf", "readlink", "ln", "exit", "warn"):
                state.ambient = "overrides activation helper " + name
            state.writes.add("function " + name)
        elif kind == "WordIter":
            variable(node["Name"]["Value"], write=True)
        elif kind == "CallExpr":
            for assignment in node.get("Assigns", []):
                name = assignment["Name"]["Value"]
                if assignment.get("Append"):
                    variable(name, first=first)
                if "Index" in assignment and not age:
                    state.unknown_read = state.unknown_write = "indexed assignment"
                variable(name, write=True)
            if args := node.get("Args"):
                call(args)
        elif kind == "DeclClause":
            if not mounts:
                declaration(node, first)
        elif kind == "UnaryTest" and node["Op"] in ("-v", "-R"):
            state.unknown_read = "variable test"
        elif kind and kind not in SIMPLE and not (
                age and kind in ("ArithmCmd", "ArithmExp", "BinaryArithm", "UnaryArithm")):
            state.unknown_read = state.unknown_write = state.ambient = "shell construct " + kind
        for key, value in node.items():
            # Most nodes only say where something is in the text.
            if key in ("Pos", "End") or not isinstance(value, (dict, list)):
                continue
            after_command = (kind == "BinaryCmd" and key == "Y" and node["Op"] in ("&&", "||")
                             or kind == "IfClause" and key == "Then"
                             or kind == "ForClause" and key == "Do"
                             and node["Loop"].get("Name", {}).get("Value") == "_")
            visit(value, first and not after_command)

    try:
        visit(json.loads(result.stdout))
    except (KeyError, TypeError, AttributeError, RecursionError, ValueError):
        return Effects(whole="unrecognized parser output")
    return state


def dependencies(states):
    """Edges run forward. A wildcard read stops at the earliest writer,
    a wildcard write at the last possible reader and an ambient change
    at the end of the shell, including the current-system update.
    """
    writers = {}
    unknown = []
    for i, state in enumerate(states):
        if state.previous and i:
            yield i - 1, i, state.previous
        if state.ambient:
            yield i, len(states) - 1, state.ambient
        if state.unknown_read and writers:
            yield min(indices[0] for indices in writers.values()), i, state.unknown_read
        for key in sorted(state.reads):
            for writer in writers.get(key, []):
                yield writer, i, key
        # A bare command may call a previously defined function. Named
        # definitions are tracked above. An unknown variable destination
        # such as read "$name" does not redefine command names.
        variables = any(key not in PROLOGUE and not key.startswith("function ") for key in state.reads)
        commands = any(key.startswith("function ") for key in state.reads)
        for writer in unknown:
            if state.unknown_read or variables or (commands and states[writer].function_write):
                yield writer, i, states[writer].unknown_write
        if state.unknown_write:
            unknown.append(i)
        for key in state.writes:
            writers.setdefault(key, []).append(i)


def groups(snippets, residual):
    """Close over earlier writers and intervening steps until no cut moves.

    Native steps can pass state to one another directly. A span only
    requires Bash when one of its endpoints needs Bash.
    """
    names = [s["name"] for s in snippets]
    # Even a replacement body that no longer mentions the generation
    # variable must retire the corresponding native operations together.
    age = [names.index(key) for key in ("agenixNewGeneration", "agenixInstall", "agenixChown")
           if key in names]
    states = [effects(s["text"], s["name"] if s["native"] else None) for s in snippets]
    reasons = {k: v for k, v in residual.items() if k in names}
    for name, state in zip(names, states):
        if state.whole:
            reason = f"{name}: {state.whole}"
            return [names], {key: reasons.get(key, reason) for key in names}
        if cause := state.unknown_read or state.unknown_write or state.ambient or state.previous:
            reasons.setdefault(name, cause)
    spans = list(dependencies(states))
    cuts = set(range(len(names)))
    while True:
        before = len(reasons)
        if any(names[i] in reasons for i in age):
            for i in age:
                reasons.setdefault(names[i], "agenix generation shared with Bash")
            for i in range(min(age), max(age) + 1):
                reasons.setdefault(names[i], "between agenix steps")
            cuts.difference_update(range(min(age) + 1, max(age) + 1))
        if "users" in reasons:
            for name in ("etc", "agenixChown"):
                if name in names:
                    reasons.setdefault(name, "users runs in Bash")
        for start, end, key in spans:
            if names[start] in reasons or names[end] in reasons:
                cuts.difference_update(range(start + 1, end + 1))
                for name in names[start:end + 1]:
                    reasons.setdefault(name, f"shares shell state ({key})")
        if len(reasons) == before:
            break
    ordered = []
    for i, name in enumerate(names):
        if i in cuts:
            ordered.append([])
        ordered[-1].append(name)
    return ordered, reasons
