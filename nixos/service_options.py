"""Follow shell options through a script and lower execution traces."""

import re

from job_script import Evaluator, Keep
from snippets import literal


# errtrace only matters to ERR traps, which do not compile with it.
SET_FLAGS = {"e": "errexit", "u": "nounset", "x": "xtrace", "f": "noglob", "E": "errtrace"}
SET_NAMES = ("errexit", "nounset", "xtrace", "noglob", "errtrace", "pipefail")
ERROR_TRAP = "ERR"
SHOPT_NAMES = ("dotglob", "nullglob", "inherit_errexit")


class Settings(set):
    """The enabled options. Some may depend on the path to a command."""

    def __init__(self, names=(), unknown=()):
        super().__init__(names)
        self.unknown = frozenset(unknown)

    def __contains__(self, name):
        if name in self.unknown:
            raise Keep("shell option depends on the path")
        return super().__contains__(name)

    def switch(self, name, on):
        self.unknown -= {name}
        (self.add if on else self.discard)(name)


class Options(Evaluator):
    """The options at each point are known at build time.

    `ignored` marks a condition, in which errexit has no effect. `dead`
    marks code after a jump, whose options no later command can see.
    """

    ignored = False
    dead = False
    deferred = False
    level = 1

    @property
    def checked(self):
        return "errexit" in self.options and not self.ignored

    @property
    def caught(self):
        """Whether a command which fails here runs an ERR trap. The trap
        counts as an option, as it also depends on the path."""
        return ERROR_TRAP in self.options and not self.ignored

    def path(self):
        return None if self.dead else (frozenset(self.options), self.options.unknown)

    def resume(self, *paths, exact=False):
        """Continue where these paths meet. A command which reads an option
        that differs between them keeps the wrapper."""
        live = {path for path in paths if path is not None}
        if exact and len(live) > 1:
            raise Keep("shell option depends on the path")
        self.dead = not live
        if live:
            shared = frozenset.intersection(*(names for names, _ in live))
            unknown = frozenset.union(*(names | unknown for names, unknown in live)) - shared
            self.options = Settings(shared, unknown.union(*(unknown for _, unknown in live)))

    def set_options(self, args):
        """Apply the arguments of set, or keep a script that lists options
        or replaces the positional parameters."""
        args = list(args)
        changes = []
        if not args:
            raise Keep("builtin or keyword set")
        while args:
            arg = args.pop(0)
            if not isinstance(arg, str) or not re.fullmatch("[-+][a-zA-Z]+", arg):
                raise Keep("builtin or keyword set")
            for flag in arg[1:]:
                name = args.pop(0) if flag == "o" and args else SET_FLAGS.get(flag)
                if name not in SET_NAMES:
                    raise Keep("unsupported shell option")
                changes.append((name, arg[0] == "-"))
        for name, on in changes:
            if name == "errexit" and on and self.ambiguous:
                raise Keep("errexit in a substitution inside a condition")
            self.options.switch(name, on)
            if name == "nounset":
                self.program.append(["nounset"] if on else ["nounset", False])
        self.program.append(["status", 0])

    def shopt(self, args):
        """Set, unset or query options. The query is a constant, too."""
        flags = ""
        args = list(args)
        while args and isinstance(args[0], str) and args[0].startswith("-"):
            flags += args.pop(0)[1:]
        if not args or any(name not in SHOPT_NAMES for name in args):
            raise Keep("builtin or keyword shopt")
        if flags in ("s", "u"):
            for name in args:
                self.options.switch(name, flags == "s")
            self.program.append(["status", 0])
        elif sorted(flags) in (["q"], ["p", "q"]):
            self.emit(["status", int(not all([name in self.options for name in args]))])
        else:
            raise Keep("builtin or keyword shopt")

    def trace(self, kind, words, head=""):
        """Print one line of set -x. Runs after the words are expanded and
        before the redirects of the command open."""
        if "xtrace" in self.options:
            self.program.append(["trace", kind, "+" * self.level + " " + head, words, self.shell])

    def tracing(self):
        return "xtrace" in self.options

    def source(self, start, end):
        text = self.text[start:end].decode()
        if "\\\n" in text:
            raise Keep("trace of a continued line")
        return text

    def unparsed(self, node):
        """The text Bash prints for a word it does not expand. It keeps
        the word as written, except for the inside of substitutions."""
        holes = []

        def visit(child):
            if isinstance(child, list):
                for item in child:
                    visit(item)
            elif isinstance(child, dict):
                kind = child.get("Type")
                if kind == "ProcSubst" or kind == "ArithmExp" and '"CmdSubst"' in repr(child).replace("'", '"'):
                    raise Keep("trace of a substitution")
                if kind == "CmdSubst":
                    if child.get("Backquotes"):
                        raise Keep("trace of a substitution")
                    holes.append(child)
                    return
                for item in child.values():
                    visit(item)

        visit(node)
        result = ""
        at = node["Pos"]["Offset"]
        for hole in sorted(holes, key=lambda h: h["Pos"]["Offset"]):
            result += self.source(at, hole["Pos"]["Offset"])
            if len(hole.get("Stmts", [])) != 1:
                raise Keep("trace of a substitution")
            result += "$(" + self.unparsed_statement(hole["Stmts"][0]) + ")"
            at = hole["End"]["Offset"]
        return result + self.source(at, node["End"]["Offset"])

    def unparsed_statement(self, stmt):
        cmd = stmt.get("Cmd", {})
        if any(stmt.get(key) for key in ("Negated", "Background", "Coprocess")):
            raise Keep("trace of a substitution")
        redirects = []
        for redirect in stmt.get("Redirs", []):
            op, target = redirect["Op"], self.unparsed(redirect["Word"])
            fd = redirect.get("N", {}).get("Value", "")
            if fd == ("0" if op == "<" else "1"):
                fd = ""
            if op in ("<", ">", ">>"):
                redirects.append(f"{fd}{op} {target}")
            elif op == ">&" and re.fullmatch("[0-9]", target):
                redirects.append(f"{fd or 1}>&{target}")
            else:
                raise Keep("trace of a substitution")
        if cmd.get("Type") == "BinaryCmd" and cmd["Op"] in ("|", "&&", "||") and not redirects:
            return f" {cmd['Op']} ".join(self.unparsed_statement(cmd[side]) for side in ("X", "Y"))
        if cmd and (cmd.get("Type") != "CallExpr" or cmd.get("Assigns")):
            raise Keep("trace of a substitution")
        return " ".join([*map(self.unparsed, cmd.get("Args", [])), *redirects])
