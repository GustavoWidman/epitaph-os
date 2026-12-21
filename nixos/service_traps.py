"""Lower exit, return and the trap which runs at the end of a shell."""

import re

from job_script import Keep, syntax
from service_arrays import Arrays
from service_words import is_list, reads


def contains(steps, test):
    return any(test(step) or any(contains(part, test) for part in step if isinstance(part, list) and part and all(
        isinstance(child, list) and child for child in part)) for step in steps)


def drops(step):
    """Whether an error of this step can end the line, but no more."""
    return (step[0] == "arith" and len(step) == 3 and step[1] is not None or step[0] == "param" and step[3] in (":", "::")
            or step[0] == "leave" and (len(step[2]) > 1 or any(map(is_list, step[2]))))


def demands(step):
    return step[0] == "param" and step[3] in ("?", ":?")


def discards(steps):
    return contains(steps, drops)


class Traps(Arrays):
    """The body of a trap runs from wherever the shell ends. It compiles
    after everything else, when every name the script writes is known, and
    takes all of those from the running shell."""

    def __init__(self, *args):
        super().__init__(*args)
        self.written = set()
        # Whether the current shell may have a trap at this point.
        self.trapped = False
        # Whether the last child shell had one.
        self.left = False
        # Whether a command substitution encloses the current shell.
        self.captured = False
        # In the body of a trap, the slot of the status the shell ends with.
        self.ending = None

    def change(self, name, value=None):
        self.written.add(name)
        super().change(name, value)

    def isolated(self, *args, substitution=False):
        saved = self.trapped, self.ending, self.captured
        self.trapped, self.ending, self.captured = False, None, self.captured or substitution
        body = super().isolated(*args, substitution=substitution)
        if self.trapped and (discards(body) or "errexit" not in self.options and (
                "nounset" in self.options or contains(body, demands))):
            # What Bash has undone by the time the trap runs depends on
            # everything around this shell.
            raise Keep("error in a subshell with a trap")
        self.left = self.trapped
        self.trapped, self.ending, self.captured = saved
        return body

    def member(self, stmt):
        body = super().member(stmt)
        if self.left and stmt["Cmd"]["Type"] != "Subshell":
            # Bash does not run the trap of a loop or a condition here.
            raise Keep("trap in a pipeline member")
        return body

    def compound(self, stmt):
        super().compound(stmt)
        if self.captured and self.trapped:
            # Bash undoes these redirects before the trap runs.
            raise Keep("redirected commands in a substitution with a trap")

    def process(self, part):
        count = len(self.traps)
        words = super().process(part)
        if len(self.traps) > count:
            # As in a command substitution, but with other exceptions.
            raise Keep("trap in a process substitution")
        return words

    def set_options(self, args):
        if self.trapped:
            raise Keep("shell option after a trap")
        super().set_options(args)

    def shopt(self, args):
        if self.trapped:
            raise Keep("shell option after a trap")
        super().shopt(args)

    def exit(self, args):
        if not args and self.ending:
            self.program.append(["restore-status", self.ending])
        elif args and not (len(args) == 1 and isinstance(args[0], str) and re.fullmatch("-?[0-9]{1,9}", args[0])):
            # The shell goes on after something other than a number.
            self.emit(["leave", "exit", args])
            return
        self.dead = True
        self.program.append(["exit", *[int(arg) % 256 for arg in args]])

    def leave(self, args):
        """Return from the innermost function, possibly out of a child."""
        self.scopes[-1].add("@return")
        if self.returns is not None:
            self.returns.append(self.path())
        self.dead = True
        if not args or len(args) == 1 and isinstance(args[0], str) and re.fullmatch("-?[0-9]{1,9}", args[0]):
            self.program.append(["return", *[int(arg) % 256 for arg in args]])
        else:
            self.program.append(["leave", "return", args])

    def trap(self, args):
        if args and args[0] == "--":
            args = args[1:]
        if len(args) == 1:
            args = ["-", *args]
        if (self.ending or len(args) != 2 or any(not isinstance(arg, str) for arg in args)
                or args[1].upper() not in ("EXIT", "0") or re.fullmatch("[0-9]+|-.+", args[0])):
            raise Keep("builtin or keyword trap")
        errexit = "errexit" in self.options
        body = None
        if args[0] not in ("", "-"):
            if self.tracing():
                # The level of its trace depends on how the shell ends.
                raise Keep("trace of a trap")
            body = []
            self.trapped = True
            self.traps.append((args[0], body, self.path(), self.level, dict(self.functions)))
        self.program.append(["trap", body, errexit])

    def finish_traps(self):
        arrays = {*self.arrays, *self.dynamic}
        for text, body, path, level, known in self.traps:
            stmts = syntax(text)
            if arrays and reads([stmts, *filter(None, known.values())], arrays):
                raise Keep("array in a trap")
            self.text = text.encode()
            # Bash calls the function which is defined when the trap runs.
            self.functions = {name: None if name in self.repeated else known.get(name) for name in self.functions}
            self.variables = {name: [[name]] for name in self.written}
            self.params = None
            self.level = level
            self.trapped = True
            self.resume(path)
            self.ending = self.slot()
            with self.nested() as steps:
                self.program.append(["special", self.ending, "?", []])
                self.program.extend(self.block(stmts, False))
            if discards(steps):
                raise Keep("line skipped in a trap")
            body.extend(steps)
