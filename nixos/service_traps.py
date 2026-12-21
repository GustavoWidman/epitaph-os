"""Lower exit, return, the trap which runs at the end of a shell and the
one which runs after a failed command."""

import re

from job_script import Keep, syntax
from service_arrays import Arrays
from service_flow import contains_step, discards
from service_options import ERROR_TRAP, Settings
from service_words import reads


def demands(step):
    return step[0] == "param" and step[3] in ("?", ":?")


class Traps(Arrays):
    """The body of a trap runs from wherever the shell ends. It compiles
    after everything else, when every name the script writes is known, and
    takes all of those from the running shell."""

    def __init__(self, *args):
        super().__init__(*args)
        self.written = set()
        # Whether the current shell may have a trap at this point.
        self.trapped = False
        # Whether the current shell has set an ERR trap, and the names which
        # any ERR trap of the script writes.
        self.armed = False
        self.error_names = set()
        # Whether errexit is ignored somewhere in a shell with a trap.
        self.lenient = False
        # Whether the last child shell had one.
        self.left = False
        # Whether a command substitution encloses the current shell.
        self.captured = False
        # In the body of a trap, the slot of the status the shell ends with.
        self.ending = None

    def record(self, name):
        self.written.add(name)
        super().record(name)

    def isolated(self, *args, substitution=False):
        saved = self.trapped, self.lenient, self.ending, self.captured, self.armed
        self.trapped, self.lenient, self.ending, self.captured, self.armed = (
            False, False, None, self.captured or substitution, False)
        start = self.path()
        if ERROR_TRAP in self.options:
            # Only the command around this shell runs the trap.
            self.options = Settings(self.options - {ERROR_TRAP}, self.options.unknown)
        body = super().isolated(*args, substitution=substitution)
        if self.trapped and (discards(body) or (self.lenient and substitution or "errexit" not in self.options) and (
                "nounset" in self.options or contains_step(body, demands))):
            # What Bash has undone by the time the trap runs depends on
            # everything around this shell.
            raise Keep("error in a subshell with a trap")
        self.left = self.trapped
        self.trapped, self.lenient, self.ending, self.captured, self.armed = saved
        self.resume(start)
        return body

    def after_error_trap(self):
        """The trap may have run, and nothing it writes is known."""
        for name in self.error_names:
            self.forget(name)

    def call(self, name, args):
        if ERROR_TRAP not in self.options:
            super().call(name, args)
            return
        # A function does not have the trap, which runs for its call.
        self.options.switch(ERROR_TRAP, False)
        with self.nested() as steps:
            super().call(name, args)
        self.options.switch(ERROR_TRAP, True)
        *before, step = steps
        if step[0] == "check":
            # The trap runs before errexit ends the shell.
            [step] = step[1]
        self.program.extend(before)
        self.emit(step)

    def block(self, statements, ignored):
        self.lenient |= ignored and self.trapped
        return super().block(statements, ignored)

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
        if self.trapped or self.armed:
            raise Keep("shell option after a trap")
        super().set_options(args)

    def shopt(self, args):
        if self.trapped or self.armed:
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
                or args[1].upper() not in ("EXIT", "0", "ERR") or re.fullmatch("[0-9]+|-.+", args[0])):
            raise Keep("builtin or keyword trap")
        if args[1].upper() == "ERR":
            self.catch(args[0])
            return
        if self.armed:
            raise Keep("both an EXIT and an ERR trap")
        errexit = "errexit" in self.options
        body = None
        if args[0] not in ("", "-"):
            if self.tracing():
                # The level of its trace depends on how the shell ends.
                raise Keep("trace of a trap")
            body = []
            self.trapped = True
            self.lenient |= self.ignored
            self.traps.append((args[0], body, self.path(), self.level, dict(self.functions)))
        self.program.append(["trap", body, errexit])

    def catch(self, text):
        """Set or remove the ERR trap."""
        if self.trapped or self.captured:
            raise Keep("both an EXIT and an ERR trap" if self.trapped else "ERR trap in a substitution")
        if self.calls:
            # It would stay after the function only if there was none.
            raise Keep("ERR trap in a function")
        if "errtrace" in self.options:
            raise Keep("inherited ERR trap")
        if text in ("", "-"):
            self.options.switch(ERROR_TRAP, False)
            self.program.append(["error-trap", None])
            return
        if self.tracing():
            raise Keep("trace of a trap")
        self.armed = True
        self.options.switch(ERROR_TRAP, False)
        body = []
        context = self.path(), self.level, dict(self.functions)
        self.error_names |= self.writes_of(text, *context)
        self.traps.append((text, body, *context))
        self.options.switch(ERROR_TRAP, True)
        self.program.append(["error-trap", body])

    def writes_of(self, text, *rest):
        """The names a trap writes. Lowering it tells, but the steps have to
        wait until the rest of the script is known."""
        state = ("text", "functions", "params", "level", "trapped", "numeric", "ending", "loops", "ignored",
                 "depth", "serial", "remaining", "space")
        saved = {name: getattr(self, name) for name in state}
        variables, written, path = self.variables, self.written.copy(), self.path()
        names = set()
        self.recording.append(names)
        self.loops, self.ignored, self.depth = [], False, 0
        self.lower_trap(text, *rest)
        self.recording.pop()
        for name, value in saved.items():
            setattr(self, name, value)
        self.variables, self.written = variables, written
        self.resume(path)
        return names

    def finish_traps(self):
        for text, body, *rest in self.traps:
            body.extend(self.lower_trap(text, *rest))

    def lower_trap(self, text, path, level, known):
        stmts = syntax(text)
        arrays = {*self.arrays, *self.dynamic}
        if arrays and reads([stmts, *filter(None, known.values())], arrays):
            raise Keep("array in a trap")
        self.text = text.encode()
        # Bash calls the function which is defined when the trap runs.
        self.functions = {name: None if name in self.repeated else known.get(name) for name in self.functions}
        self.variables = {name: [[name]] for name in self.written}
        self.params = None
        self.level = level
        self.trapped = True
        # A name may not have its value yet when the trap runs.
        self.numeric = False
        self.resume(path)
        self.ending = self.slot()
        with self.nested() as steps:
            self.program.append(["special", self.ending, "?", []])
            self.program.extend(self.block(stmts, False))
        if discards(steps):
            raise Keep("line skipped in a trap")
        return steps
