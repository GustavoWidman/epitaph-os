"""Lower shell control flow to service steps."""

from contextlib import contextmanager
import re

from job_script import Keep, join
from service_options import Settings
from service_tests import Tests
from service_words import is_list, unquoted
from snippets import literal


def contains_step(steps, test):
    return any(test(step) or any(contains_step(part, test) for part in step if isinstance(part, list) and part and all(
        isinstance(child, list) and child for child in part)) for step in steps)


def drops(step):
    """Whether an error of this step can end the line, but no more."""
    return (step[0] == "arith" and len(step) == 3 and step[1] is not None or step[0] == "param" and step[3] in (":", "::")
            or step[0] == "leave" and (len(step[2]) > 1 or any(map(is_list, step[2]))))


def discards(steps):
    return contains_step(steps, drops)


class Flow(Tests):
    """Emit explicit status and variable operations for nonconstant scripts.

    A variable maps to its known string or a reference to its current slot.
    Private slots snapshot arguments before a call can mutate their sources.
    """

    def __init__(self, text, environment, coreutils, options, resolve, shell, numeric=True):
        super().__init__(lambda name: environment(name, required_value="nounset" in self.options),
                         lambda name: coreutils(name, self.search_path()), Settings(options), True)
        self.text = self.script = text.encode()
        self.resolve = lambda name: resolve(name, self.search_path())
        self.shell = shell
        self.functions = {}
        # The text around functions which are not from the script itself.
        self.texts = {}
        self.numeric = numeric
        self.numbers, self.loose, self.assumed = set(), set(), set()
        # Slots whose value has neither blanks nor pattern characters.
        self.plain = set()
        self.traps = []
        self.calls = []
        self.returns = []
        self.scopes = []
        self.snapshot = False
        # An errexit setting inside a substitution may or may not be
        # ignored there, depending on which part of a condition it is.
        self.ambiguous = False
        self.simple_words = False
        self.loops = []
        self.loop_writes = {}
        self.recording = []
        if "nounset" in options:
            self.program.append(["nounset"])
        self.params = []
        self.arrays = {}
        self.dynamic = {}
        # Whether the current command may start a process to read from, and
        # whether it has.
        self.spawns = self.spawned = False
        self.lengths = {}
        self.serial = 0
        self.remaining = 8192
        self.space = 256 * 1024

    def search_path(self):
        """The PATH the script has set, or None for that of the unit."""
        path = self.variables.get("PATH")
        if path is not None and not isinstance(path, str):
            raise Keep("dynamic search path")
        return path

    @contextmanager
    def nested(self):
        """Collect the steps emitted in the body of the with statement."""
        outer, self.program = self.program, []
        steps = self.program
        try:
            yield steps
        finally:
            self.program = outer

    def block(self, statements, ignored):
        if self.depth >= 16:
            raise Keep("deeply nested commands")
        self.depth += 1
        previous, self.ignored = self.ignored, ignored
        known = self.functions.copy()
        with self.nested() as steps:
            self.sequence(statements)
        for name, body in self.functions.items():
            if known.get(name) is not body:
                # The definition need not have run, or not in this shell.
                self.functions[name] = None
        self.ignored = previous
        self.depth -= 1
        return steps

    def isolated(self, statements, ignored, *, substitution=False):
        """Compile the body of a child shell. Changes to options and jumps
        do not leave it."""
        saved = self.path(), self.loops, self.level, self.ambiguous
        self.loops = []
        if substitution:
            self.level += 1
            self.ambiguous |= ignored and not self.simple_words
            if "inherit_errexit" not in self.options:
                self.options = Settings(self.options, self.options.unknown)
                self.options.switch("errexit", False)
            elif self.ambiguous and "errexit" in self.options:
                raise Keep("errexit in a substitution inside a condition")
        words, self.simple_words = self.simple_words, False
        spawns, self.spawns = self.spawns, False
        returns, self.returns = self.returns, None
        body = self.block(statements, ignored)
        self.simple_words, self.spawns = words, spawns
        self.returns = returns
        path, self.loops, self.level, self.ambiguous = saved
        self.resume(path)
        return body

    def emit(self, step):
        """Add a command whose failure counts."""
        if step == ["status", 0] or step[0] == "set" and step[-1] == "ok":
            caught = False
        else:
            caught = self.caught
        if caught:
            step = ["caught", [step]]
        self.program.append(["check", [step]] if self.checked else step)
        if caught:
            self.after_error_trap()

    def attempt(self, *step):
        """Add a run, which has its own mark for errexit."""
        if self.caught:
            self.emit(["try", *step])
        else:
            self.program.append(["run" if self.checked else "try", *step])

    def merge(self, before):
        for key in before.keys() | self.variables.keys():
            if before.get(key) != self.variables.get(key):
                if key not in before:
                    self.loose.add(key)
                self.forget(key)

    def case(self, cmd):
        if self.tracing():
            self.trace("text", [f"case {self.unparsed(cmd['Word'])} in"])
        slot = self.slot()
        status = self.slot()
        self.program.append(["special", status, "?", []])
        self.program.append(["set", slot, join(self.word(self.tilde(cmd["Word"]), True)), "last"])
        before = self.variables.copy()
        start = self.path()
        paths = []
        arms = []
        after = set(before)
        for item in cmd.get("Items", []):
            if item.get("Op") not in (";;", None, ""):
                raise Keep("case fallthrough")
            self.variables = before.copy()
            self.resume(start)
            cond = []
            for pattern in item["Patterns"]:
                with self.nested() as test:
                    value = self.pattern(pattern)
                    test.append(["match", [[slot]], value, self.shell])
                cond = [["||", cond, test]] if cond else test
            body = self.block(item.get("Stmts", []), self.ignored)
            arms.append((cond, [["restore-status", status], *body] if body else []))
            after.update(self.variables)
            paths.append(self.path())
        self.resume(start, *paths)
        for key in after:
            if key not in before:
                self.loose.add(key)
            self.forget(key)
        chain = []
        for cond, body in reversed(arms):
            chain = [["when", cond, body, chain]]
        self.program.extend(chain or [["status", 0]])

    def branch(self, cmd):
        if not cmd.get("Cond"):
            if not cmd.get("Then"):
                self.program.append(["status", 0])
            self.sequence(cmd.get("Then", []))
            return
        cond = self.block(cmd["Cond"], True)
        # On the first iteration a condition may be constant only because
        # we haven't seen the assignments on the back edge yet.
        if not self.recording and len(cond) == 1 and cond[0][0] == "status":
            if cond[0][1] == 0:
                self.program.append(["status", 0])
                self.sequence(cmd.get("Then", []))
            else:
                self.program.extend(cond)
                self.branch(cmd.get("Else", {}))
            return
        before = self.variables.copy()
        start = self.path()
        yes = self.block(cmd.get("Then", []), self.ignored)
        end = self.path()
        self.resume(start)
        after, self.variables = self.variables, before
        other = cmd.get("Else")
        no = self.block([{"Pos": other["Pos"], "Cmd": dict(other, Type="IfClause")}],
                        self.ignored) if other else []
        self.merge(after)
        self.resume(end, self.path())
        self.program.append(["when", cond, yes, no])

    def connective(self, cmd):
        left = self.block([cmd["X"]], True)
        before = self.variables.copy()
        start = self.path()
        right = self.block([cmd["Y"]], self.ignored)
        self.merge(before)
        self.resume(start, self.path())
        self.program.append([cmd["Op"], left, right])

    def loop(self, cmd):
        loop = cmd["Loop"]
        if loop["Type"] != "WordIter" or "InPos" not in loop or cmd.get("Select") or cmd.get("Braces"):
            raise Keep("unsupported for loop")
        name = self.target(loop["Name"]["Value"])
        self.spawns = False
        with self.expanded():
            items = self.loop_items(map(self.tilde, loop.get("Items", [])))
        if not self.constant_loop(cmd, name, items):
            self.loop_body(cmd, name, items)

    def constant_loop(self, cmd, name, items):
        """Follow a loop which only assigns constants, such as one that
        builds the search path. Only the last value of each name counts."""
        body = cmd.get("Do", [])
        if self.tracing() or not items or not all(isinstance(item, str) for item in items) or any(
                stmt.get("Cmd", {}).get("Type") != "CallExpr" or stmt["Cmd"].get("Args")
                or any(stmt.get(key) for key in ("Redirs", "Negated", "Background", "Coprocess"))
                or any(key in arg for arg in stmt["Cmd"]["Assigns"] for key in ("Append", "Array", "Index"))
                for stmt in body):
            return False
        variables, loose = self.variables.copy(), self.loose.copy()
        counts = self.serial, self.remaining, self.space
        ignored, self.ignored = self.ignored, True
        with self.nested() as steps:
            for item in items:
                self.program.append(["set", name, item, "ok"])
                self.change(name, item)
                for stmt in body:
                    self.assignments(stmt["Cmd"]["Assigns"])
        self.ignored = ignored
        if all(step[0] == "set" and isinstance(step[2], str) for step in steps):
            self.program.extend({step[1]: [*step[:3], "ok"] for step in steps}.values())
            return True
        self.variables, self.loose = variables, loose
        self.serial, self.remaining, self.space = counts
        return False

    def loop_items(self, words):
        items = []
        for word in words:
            pattern = literal(word)
            if re.search(r"[*?\[]", pattern) and "noglob" not in self.options:
                if re.search(r"[*?\[]", pattern.rpartition("/")[0]) or re.search(r"[~{}\\]", pattern):
                    items.extend(self.word(word))
                    continue
                if any(prefix in pattern for prefix in ("[[:", "[[.", "[[=")):
                    raise Keep("locale-specific glob class")
                items.append({"glob": pattern, "dot": "dotglob" in self.options,
                              "null": "nullglob" in self.options, "shell": self.shell})
            else:
                items.extend(self.word(word))
        return items

    def loop_body(self, cmd, name=None, items=None):
        before = self.variables.copy()
        start = self.path()
        plain = name and unquoted(cmd.get("Do", []), name) and all(
            re.fullmatch(r"[\w./:,+=@%-]+", item, re.ASCII) if isinstance(item, str) else self.is_plain(item)
            for item in items)

        def compile_body():
            outer = self.loops
            jumps = {"break": [], "continue": []}
            self.resume(start)
            if name:
                self.change(name)
                cond = None
            else:
                self.loops = []
                cond = self.block(cmd["Cond"], True)
            # Only a break leaves a loop whose condition is constant.
            endless = cond and not cmd.get("Until") and all(
                step[0] == "trace" or step == ["status", 0] for step in cond)
            done = None if endless else self.path()
            self.loops = [*outer, jumps]
            with self.nested() as head:
                if name and self.tracing():
                    text = " ".join(map(self.unparsed, cmd["Loop"].get("Items", [])))
                    self.trace("text", [f"for {cmd['Loop']['Name']['Value']} in {text}"])
                if plain:
                    slot = self.slot()
                    self.program.append(["set", slot, [[name]], "last"])
                    self.plain.add(slot)
                    self.variables[name] = [[slot]]
            body = head + self.block(cmd.get("Do", []), self.ignored)
            if plain:
                self.plain.remove(slot)
            self.loops = outer
            # Each iteration starts with the options of the first.
            self.resume(start, self.path(), *jumps["continue"], exact=True)
            self.resume(done, *jumps["break"])
            return cond, body

        # A nested loop already analysed on the dry run needs only its
        # emitting pass. Cache names, never the values from that pass.
        # The names depend on the functions that the loop calls.
        identity = id(cmd), *((key, id(body)) for key, body in self.functions.items())
        if identity not in self.loop_writes:
            names = set()
            traps = len(self.traps)
            saved = self.serial, self.remaining, self.space
            self.recording.append(names)
            compile_body()
            self.recording.pop()
            self.serial, self.remaining, self.space = saved
            del self.traps[traps:]
            self.variables = before.copy()
            self.loop_writes[identity] = names
        for key in self.loop_writes[identity]:
            self.forget(key)
        cond, body = compile_body()
        self.merge(before)
        if name:
            self.program.append(["for", name, items, body])
        else:
            self.program.append(["until" if cmd.get("Until") else "while", cond, body])

    def jump(self, name, args):
        count = args[0] if args else "1"
        if not self.loops or len(args) > 1:
            raise Keep(f"builtin or keyword {name}")
        if not isinstance(count, str) or not re.fullmatch("[1-9][0-9]{0,8}", count):
            raise Keep("loop control count")
        count = min(int(count), len(self.loops))
        self.loops[-count][name].append(self.path())
        self.dead = True
        self.program.append([name, count])

    def call(self, name, args):
        if name in self.calls:
            raise Keep("recursive function")
        if not self.functions[name]:
            raise Keep("function which may not be defined")
        previous, self.params = self.params, []
        for arg in args:
            if is_list(arg):
                raise Keep("variable number of function arguments")
            if isinstance(arg, str) or self.is_plain(arg):
                self.params.append(arg)
            else:
                slot = self.slot()
                self.program.append(["set", slot, arg, "last"])
                self.params.append([[slot]])
        self.calls.append(name)
        text, self.text = self.text, self.texts.get(id(self.functions[name]), self.script)
        self.scopes.append(set())
        before = self.variables.copy()
        loops, self.loops = self.loops, []
        returns, self.returns = self.returns, []
        body = self.block([self.functions[name]], self.ignored)
        self.resume(self.path(), *self.returns)
        self.loops, self.returns = loops, returns
        scope = self.scopes.pop()
        self.calls.pop()
        self.text = text
        self.params = previous
        if scope:
            self.merge(before)
        self.emit(["function" if scope else "group", body])

    def member(self, stmt):
        return self.isolated([stmt], self.ignored)

    def pipeline(self, stmt):
        members = []
        merge_error = False
        while stmt.get("Cmd", {}).get("Type") == "BinaryCmd" and stmt["Cmd"]["Op"] in ("|", "|&"):
            cmd = stmt["Cmd"]
            members.append((cmd["Y"], merge_error))
            stmt = cmd["X"]
            merge_error = cmd["Op"] == "|&"
        members.append((stmt, merge_error))
        parts = []
        for member, merge_error in reversed(members):
            if merge_error:
                # Bash applies the implicit 2>&1 after explicit redirects.
                dup = {"Op": ">&", "N": {"Value": "2"},
                       "Word": {"Parts": [{"Type": "Lit", "Value": "1"}]}}
                member = dict(member, Redirs=[*member.get("Redirs", []), dup])
            saved = self.variables.copy()
            parts.append(self.member(member))
            self.variables = saved
        step = ["pipe", "pipefail" in self.options, parts]
        if self.caught and not self.checked and members[0][0].get("Cmd", {}).get("Type") == "Subshell":
            # Bash runs the trap for the last subshell and once more for
            # the pipeline.
            if step[1]:
                raise Keep("subshell at the end of a pipeline with a trap")
            step = ["caught", [step]]
        self.emit(step)
