"""Lower shell control flow and builtins to service steps."""

from contextlib import contextmanager
import re

from job_script import BUILTINS, KEYWORDS, Keep, echo, join, parse, simple
from service_tests import Tests
from service_words import contains, is_list, mutates, reads
from snippets import literal


class Compiler(Tests):
    """Emit explicit status and variable operations for nonconstant scripts.

    A variable maps to its known string or a reference to its current slot.
    Private slots snapshot arguments before a call can mutate their sources.
    """

    def __init__(self, environment, coreutils, options, resolve, shell):
        super().__init__(lambda name: environment(name, required_value="nounset" in options),
                         coreutils, options, True)
        self.resolve = resolve
        self.shell = shell
        self.functions = {}
        self.calls = []
        self.scopes = []
        self.snapshot = False
        self.loops = 0
        self.loop_writes = {}
        self.recording = []
        if "nounset" in options:
            self.program.append(["nounset"])
        self.params = []
        self.arrays = {}
        self.lengths = {}
        self.serial = 0
        self.remaining = 8192
        self.space = 256 * 1024
        self.checked = True


    def case(self, cmd):
        slot = self.slot()
        status = self.slot()
        self.program.append(["special", status, "?", []])
        self.program.append(["set", slot, join(self.word(cmd["Word"], True)), "last"])
        before = self.variables.copy()
        arms = []
        after = set(before)
        for item in cmd.get("Items", []):
            if item.get("Op") not in (";;", None, ""):
                raise Keep("case fallthrough")
            self.variables = before.copy()
            cond = []
            for pattern in item["Patterns"]:
                start = len(self.program)
                value = self.pattern(pattern)
                test = self.program[start:] + [["match", [[slot]], value, self.shell]]
                del self.program[start:]
                cond = [["||", cond, test]] if cond else test
            body = self.block(item.get("Stmts", []), self.checked)
            arms.append((cond, [["restore-status", status], *body] if body else []))
            after.update(self.variables)
        for key in after:
            self.change(key)
        chain = []
        for cond, body in reversed(arms):
            chain = [["when", cond, body, chain]]
        self.program.extend(chain or [["status", 0]])


    def isolated(self, statements, checked):
        outer, self.loops = self.loops, 0
        body = self.block(statements, checked)
        self.loops = outer
        return body


    def block(self, statements, checked):
        if self.depth >= 16:
            raise Keep("deeply nested commands")
        self.depth += 1
        outer, self.program = self.program, []
        previous, self.checked = self.checked, checked
        self.sequence(statements)
        result, self.program = self.program, outer
        self.checked = previous
        self.depth -= 1
        return result


    @contextmanager
    def nested(self):
        """Collect the steps emitted in the body of the with statement."""
        outer, self.program = self.program, []
        steps = self.program
        try:
            yield steps
        finally:
            self.program = outer

    def emit(self, step):
        self.program.append(["check", [step]] if self.checked else step)


    def merge(self, before):
        # A name defined on just one path may still be unset under nounset.
        for key in before.keys() | self.variables.keys():
            if key not in before or key not in self.variables:
                if "nounset" in self.options and self.environment(key) is None:
                    self.variables.pop(key, None)
                    continue
            if before.get(key) != self.variables.get(key):
                self.change(key)


    def assignments(self, args):
        begin = len(self.program)
        capture = False
        for i, arg in enumerate(args):
            name = arg["Name"]["Value"]
            self.assignable(name)
            if "Array" in arg and not self.depth and len(args) == 1:
                self.declare_array({"Variant": {"Value": "declare"}, "Args": [
                    {"Value": {"Parts": [{"Type": "Lit", "Value": "-a"}]}}, arg]})
                # A bare array assignment, unlike declare -a, takes the
                # status of the last substitution in its elements.
                if any(s[0] in ("capture", "read-file", "param") for s in self.program[begin:]):
                    body = self.program[begin:]
                    del self.program[begin:]
                    self.emit(["assign", body])
                return
            if arg.get("Append") or "Index" in arg or "Array" in arg:
                raise Keep("complex assignment")
            start = len(self.program)
            value = join(self.word(arg.get("Value", {}), assignment=True))
            capture |= any(s[0] in ("capture", "read-file") for s in self.program[start:])
            self.change(name, value)
            step = ["set", name, value, "last" if capture else "ok"]
            if i == len(args) - 1:
                # A lazy parameter operand can skip a substitution. Only
                # the last substitution actually run sets assignment status.
                if any(s[0] == "param" and s[-2] for s in self.program[begin:]):
                    body = self.program[begin:] + [step]
                    del self.program[begin:]
                    self.emit(["assign", body])
                else:
                    self.emit(step)
            else:
                self.program.append(step)


    def declare(self, stmt, cmd):
        args = cmd.get("Args", [])
        variant = cmd["Variant"]["Value"]
        flagged = variant == "declare" and args and literal(args[0].get("Value", {})) == "-x"
        if flagged:
            variant, args = ("local" if self.calls else "export"), args[1:]
        if variant not in ("local", "export") or not args:
            if stmt.get("Redirs"):
                raise Keep("redirected declaration")
            self.declare_array(cmd)
            return
        if variant == "local" and not self.calls:
            raise Keep("local outside function")
        # Expand all the values before the first assignment.
        previous = self.snapshot
        self.snapshot |= len(args) > 1 or mutates(stmt.get("Redirs", []))
        values = []
        for arg in args:
            name = arg.get("Name", {}).get("Value", "")
            self.assignable(name)
            if any(k in arg for k in ("Append", "Array", "Index")):
                raise Keep("complex declaration")
            values.append((name, None if arg.get("Naked") else join(self.word(arg.get("Value", {}), True))))
        self.snapshot = previous
        redirects = self.redirects(stmt)
        with self.nested() as body:
            for name, value in values:
                if variant == "local":
                    self.scopes[-1].add(name)
                self.program.append([variant, name, value])
                if variant == "local" and flagged:
                    self.program.append(["export", name, None])
                self.change(name)
        self.program.extend([["redirect", self.checked, redirects, body]] if redirects else body)

    def declare_array(self, cmd):
        args = cmd.get("Args", [])
        if (self.depth or cmd["Variant"]["Value"] != "declare" or len(args) != 2
                or literal(args[0].get("Value", {})) != "-a" or "Array" not in args[1]
                or any(key in args[1] for key in ("Append", "Index"))):
            raise Keep("unsupported declaration")
        name = args[1]["Name"]["Value"]
        self.assignable(name)
        if name in self.variables:
            raise Keep("array reassignment")
        values = []
        for elem in args[1]["Array"].get("Elems", []):
            if "Index" in elem:
                raise Keep("indexed array assignment")
            values.extend(self.word(elem["Value"]))
        if any(not isinstance(v, str) for v in values):
            slot, length = self.slot("%"), self.slot()
            self.program.append(["values", slot, length, values])
            self.lengths[name] = [[length]]
            values = [[[slot]]]
        self.arrays[name] = values
        self.empty_arrays.add(name)
        self.program.append(["array", name])


    def branch(self, cmd):
        if not cmd.get("Cond"):
            if not cmd.get("Then"):
                self.program.append(["status", 0])
            self.sequence(cmd.get("Then", []))
            return
        cond = self.block(cmd["Cond"], False)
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
        yes = self.block(cmd.get("Then", []), self.checked)
        after, self.variables = self.variables, before
        other = cmd.get("Else")
        no = self.block([{"Pos": other["Pos"], "Cmd": dict(other, Type="IfClause")}],
                        self.checked) if other else []
        self.merge(after)
        self.program.append(["when", cond, yes, no])


    def loop(self, cmd):
        loop = cmd["Loop"]
        if loop["Type"] != "WordIter" or "InPos" not in loop or cmd.get("Select") or cmd.get("Braces"):
            raise Keep("unsupported for loop")
        name = loop["Name"]["Value"]
        self.assignable(name)
        items = []
        for word in loop.get("Items", []):
            pattern = literal(word)
            if "noglob" not in self.options and re.search(r"[*?\[]", pattern):
                if re.search(r"[*?\[]", pattern.rpartition("/")[0]) or re.search(r"[~{}\\]", pattern):
                    items.extend(self.word(word))
                    continue
                if any(prefix in pattern for prefix in ("[[:", "[[.", "[[=")):
                    raise Keep("locale-specific glob class")
                items.append({"glob": pattern, "dot": "dotglob" in self.options,
                              "null": "nullglob" in self.options, "shell": self.shell})
            else:
                items.extend(self.word(word))
        self.loop_body(cmd, name, items)


    def loop_body(self, cmd, name=None, items=None):
        before = self.variables.copy()

        def compile_body():
            outer = self.loops
            if name:
                self.change(name)
                cond = None
            else:
                self.loops = 0
                cond = self.block(cmd["Cond"], False)
            self.loops = outer + 1
            body = self.block(cmd.get("Do", []), self.checked)
            self.loops = outer
            return cond, body

        # A nested loop already analysed on the dry run needs only its
        # emitting pass. Cache names, never the values from that pass.
        identity = id(cmd)
        if identity not in self.loop_writes:
            names = set()
            saved = self.serial, self.remaining, self.space
            self.recording.append(names)
            compile_body()
            self.recording.pop()
            self.serial, self.remaining, self.space = saved
            self.variables = before.copy()
            self.loop_writes[identity] = names
        for key in self.loop_writes[identity]:
            self.change(key)
        cond, body = compile_body()
        self.merge(before)
        if name:
            self.program.append(["for", name, items, body])
        else:
            self.program.append(["until" if cmd.get("Until") else "while", cond, body])


    def call(self, name, args):
        if name in self.calls:
            raise Keep("recursive function")
        previous, self.params = self.params, []
        for arg in args:
            if is_list(arg):
                raise Keep("variable number of function arguments")
            if isinstance(arg, str):
                self.params.append(arg)
            else:
                slot = self.slot()
                self.program.append(["set", slot, arg, "ok"])
                self.params.append([[slot]])
        self.calls.append(name)
        self.scopes.append(set())
        before = self.variables.copy()
        body = self.isolated([self.functions[name]], self.checked)
        scope = self.scopes.pop()
        self.calls.pop()
        self.params = previous
        if scope:
            self.merge(before)
        self.emit(["function" if scope else "group", body])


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
            parts.append(self.isolated([member], self.checked))
            self.variables = saved
        self.emit(["pipe", "pipefail" in self.options, parts])


    def statement(self, stmt):
        self.remaining -= 1
        if self.remaining < 0:
            raise Keep("too many inlined commands")
        cmd = simple(dict(stmt, Negated=False, Redirs=[]))
        kind = cmd.get("Type")
        if stmt.get("Negated"):
            self.program.append(["not", self.block([dict(stmt, Negated=False)], False)])
        elif not cmd and stmt.get("Redirs"):
            # A redirection alone opens the target and returns its status.
            self.program.append(["run" if self.checked else "try", ":", "", self.redirects(stmt)])
        elif stmt.get("Redirs") and kind not in ("CallExpr", "DeclClause"):
            redirects = self.redirects(stmt)
            body = self.block([dict(stmt, Redirs=[])], self.checked)
            self.program.append(["redirect", self.checked, redirects, body])
        elif kind == "CaseClause":
            self.case(cmd)
        elif kind == "WhileClause":
            self.loop_body(cmd)
        elif kind == "IfClause":
            self.branch(cmd)
        elif kind == "BinaryCmd":
            if cmd["Op"] in ("|", "|&"):
                self.pipeline(stmt)
                return
            if cmd["Op"] not in ("&&", "||"):
                raise Keep("pipeline or control operator")
            left = self.block([cmd["X"]], False)
            before = self.variables.copy()
            right = self.block([cmd["Y"]], self.checked)
            self.merge(before)
            self.program.append([cmd["Op"], left, right])
        elif kind == "ForClause":
            self.loop(cmd)
        elif kind == "FuncDecl":
            name = cmd["Name"]["Value"]
            if self.depth or name in self.functions or name in BUILTINS | KEYWORDS:
                raise Keep("conditional or repeated function definition")
            self.functions[name] = cmd["Body"]
            self.program.append(["status", 0])
        elif kind == "Block":
            self.program.append(["group", self.block(cmd.get("Stmts", []), self.checked)])
        elif kind == "Subshell":
            before = self.variables.copy()
            self.emit(["sub", self.isolated(cmd.get("Stmts", []), self.checked)])
            self.variables = before
        elif kind == "DeclClause":
            self.declare(stmt, cmd)
        elif kind == "ArithmCmd":
            start = len(self.program)
            try:
                test = self.test(cmd)
            except Keep:
                del self.program[start:]
                test = self.arithmetic_step(cmd["X"], None)
            self.emit(test)
        elif kind == "TestClause":
            self.emit(self.test(cmd))
        elif kind == "CallExpr":
            self.command(stmt, cmd)
        else:
            raise Keep("shell construct " + str(kind))


    def command(self, stmt, cmd):
        if not cmd.get("Args"):
            if stmt.get("Redirs"):
                raise Keep("redirected assignment")
            self.assignments(cmd.get("Assigns", []))
            return
        # Bash expands the words, then the assignments in front of them,
        # then the redirects. Each may change a value read by the others.
        previous = self.snapshot
        self.snapshot |= bool(cmd.get("Assigns")) or mutates(stmt.get("Redirs", []))
        words = self.arguments(cmd)
        self.snapshot = previous
        if not words or not isinstance(words[0], str):
            raise Keep("dynamic command")
        name, *args = words
        if name == "[":
            if literal(cmd["Args"][-1]) != "]":
                raise Keep("malformed test")
            args = args[:-1]
        pairs = self.temporary(cmd.get("Assigns", []), name)
        redirects = self.redirects(stmt)
        with self.nested() as body:
            if name in BUILTINS | KEYWORDS or name in self.functions:
                own = name in ("echo", ":", "true", "exec")
                self.builtin(name, args, redirects if own else [], pairs)
                if redirects and not own:
                    body[:] = [["redirect", self.checked, redirects, body[:]]]
            else:
                self.external(words, redirects, "run" if self.checked else "try")
                if pairs:
                    body[:] = [["environment", pairs, body[:]]]
        self.program.extend(body)

    def temporary(self, assigns, name):
        """Expand assignments which last for a single command."""
        if assigns and (name in self.functions or name in BUILTINS - {"read"}):
            raise Keep("command-local assignment on builtin")
        pairs = []
        for arg in assigns:
            if any(k in arg for k in ("Index", "Array", "Append")):
                raise Keep("complex command assignment")
            key = arg["Name"]["Value"]
            if name == "read" and key != "IFS" or any(key == other for other, _ in pairs):
                raise Keep("read environment" if name == "read" else "repeated assignment")
            if key == "PATH" and "/" not in name:
                raise Keep("temporary search path")
            # A later assignment sees the earlier ones, but the command's
            # own words do not. Substitutions inherit them as well.
            if pairs and (reads(arg, {k for k, _ in pairs}) or contains(arg, "CmdSubst")):
                raise Keep("assignment depends on another in the same command")
            pairs.append([key, join(self.word(arg.get("Value", {}), True))])
        return pairs

    def builtin(self, name, args, redirects, pairs):
        mode = "run" if self.checked else "try"
        if name in ("test", "["):
            self.emit(self.test_command(args))
        elif name == "read":
            self.read(args, pairs[0][1] if pairs else None)
        elif name == "printf":
            if args and args[0] == "--":
                args = args[1:]
            if not args or not isinstance(args[0], str) or args[0].startswith("-") or not re.fullmatch(
                    r"(?:[^%]|%[sdq%])*", args[0]):
                raise Keep("unsupported printf format")
            self.emit(["printf", args[0], args[1:], self.shell])
        elif name == "echo":
            self.program.append([mode, "echo", echo(args), redirects])
        elif name in (":", "true"):
            self.program.append([mode, ":", "", redirects] if redirects else ["status", 0])
        elif name == "exec" and args and isinstance(args[0], str) and not args[0].startswith("-"):
            self.external(args, redirects, "exec" if self.checked or not redirects else "try-exec")
        elif name in self.functions:
            self.call(name, args)
        elif name == "set" and args in (["-e"], ["-o", "errexit"]) and not self.depth:
            # The generated prologue has already enabled errexit.
            self.program.append(["status", 0])
        elif name == "set" and args in (["-o", "pipefail"], ["+o", "pipefail"]) and not self.depth:
            if args[0] == "-o":
                self.options.add("pipefail")
            else:
                self.options.discard("pipefail")
            self.program.append(["status", 0])
        elif name in ("break", "continue") and self.loops and len(args) <= 1:
            count = args[0] if args else "1"
            if not isinstance(count, str) or not re.fullmatch("[1-9][0-9]{0,8}", count):
                raise Keep("loop control count")
            self.program.append([name, min(int(count), self.loops)])
        elif name == "return" and self.calls and (not args or len(args) == 1 and isinstance(args[0], str)
                                                 and re.fullmatch("-?[0-9]{1,9}", args[0])):
            self.scopes[-1].add("@return")
            self.program.append(["return", *[int(arg) % 256 for arg in args]])
        elif name == "unset" and args:
            for key in args:
                if not isinstance(key, str):
                    raise Keep("dynamic unset")
                if key in self.functions:
                    raise Keep("unset function")
                self.assignable(key)
                self.change(key)
                self.program.append(["unset", key])
        elif name == "false":
            self.emit(["status", 1])
        elif name == "exit" and (not args or len(args) == 1 and isinstance(args[0], str)
                                and re.fullmatch("[0-9]{1,3}", args[0])):
            self.program.append(["exit", *[int(arg) % 256 for arg in args]])
        elif name == "umask" and len(args) == 1 and isinstance(args[0], str) and re.fullmatch("0?[0-7]{3}", args[0]):
            self.program.append(["umask", int(args[0], 8)])
        elif name == "cd" and len(args) == 1 and isinstance(args[0], str) and not args[0].startswith("-"):
            if not args[0] or any(part in (".", "..") for part in args[0].split("/")):
                raise Keep("unsupported logical cd path")
            self.emit(["cd", args[0]])
        elif name == "shopt" and args[:1] == ["-s"] and len(args) > 1 and all(
                a in ("dotglob", "nullglob") for a in args[1:]) and not self.depth:
            self.options.update(args[1:])
            self.program.append(["status", 0])
        elif name == "set" and args in (["-f"], ["-o", "noglob"]) and not self.depth:
            self.options.add("noglob")
            self.program.append(["status", 0])
        else:
            raise Keep(f"builtin or keyword {name}")


    def read(self, args, ifs):
        raw = nul = False
        while args and isinstance(args[0], str) and args[0].startswith("-"):
            option = args.pop(0)
            if option == "-r":
                raw = True
            elif option == "-d" and args and args.pop(0) == "":
                nul = True
            elif option == "--":
                break
            else:
                raise Keep("read option")
        for name in args or ["REPLY"]:
            if not isinstance(name, str):
                raise Keep("dynamic read name")
            self.assignable(name)
            self.change(name)
        self.emit(["read", raw, nul, ifs, args])


    def external(self, argv, redirects, mode):
        path = self.resolve(argv[0])
        self.program.append([mode, path, argv, *([redirects] if redirects else [])])


def compile_program(text, shell, environment, coreutils, resolve):
    try:
        stmts, options = parse(text, shell)
        compiler = Compiler(environment, coreutils, options, resolve, shell)
        compiler.sequence(stmts)

        def bounded(steps, depth=0):
            if depth > 16:
                raise Keep("deeply nested program at line " + str(stmts[0]["Pos"]["Line"]))
            for index, (op, *args) in enumerate(steps):
                if op == "exec" and index + 1 != len(steps):
                    raise Keep("non-final exec at line " + str(stmts[0]["Pos"]["Line"]))
                if op == "param":
                    bounded(args[-2], depth + 1)
                elif op in ("check", "group", "not", "sub", "capture", "for", "function",
                            "environment", "redirect", "assign"):
                    bounded(args[-1], depth + 1)
                elif op in ("when", "&&", "||", "while", "until", "pipe"):
                    for body in (args[1] if op == "pipe" else args):
                        bounded(body, depth + 1)

        bounded(compiler.program)
        return {}, compiler.program
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, ValueError):
        raise Keep("unrecognized parser output")
