"""Lower shell control flow and residual word expansions to service steps."""

import re

from job_script import (BUILTINS, INHERITED, KEYWORDS, SPECIAL, Evaluator, Keep, echo, join,
                        parameter, parse, simple)
from snippets import literal


class Compiler(Evaluator):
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
        self.params = None
        self.arrays = {}
        self.serial = 0
        self.remaining = 8192
        self.space = 256 * 1024
        self.checked = True

    def slot(self):
        if self.serial >= 8192:
            raise Keep("too many temporary variables")
        self.serial += 1
        return "@" + str(self.serial)

    def charge(self, fields):
        for word in fields:
            self.space -= 1 + (len(word) if isinstance(word, str)
                               else sum(len(part) if isinstance(part, str) else 1 for part in word))
            if self.space < 0:
                raise Keep("oversized expansion")
        return fields

    def word(self, word, assignment=False):
        parts = word.get("Parts", [])
        if not assignment and len(parts) == 1 and parts[0]["Type"] == "DblQuoted":
            quoted = parts[0].get("Parts", [])
            if len(quoted) == 1 and not parts[0].get("Dollar"):
                part = quoted[0]
                if parameter(part) == "@" and self.params is not None:
                    return self.charge(self.params)
                name = parameter(part, "Index")
                if name in self.arrays and literal(part.get("Index", {})) == "@":
                    return self.charge(self.arrays[name])
        return self.charge(super().word(word, assignment))

    def expand(self, part, quoted):
        name = parameter(part)
        if self.params is not None:
            if name == "#":
                return str(len(self.params))
            if name and name in "123456789" and len(name) == 1:
                if int(name) <= len(self.params):
                    return self.params[int(name) - 1]
                if "nounset" not in self.options:
                    return ""
        array = parameter(part, "Index", "Length")
        if array in self.arrays and part.get("Length") and literal(part.get("Index", {})) in ("@", "*"):
            return str(len(self.arrays[array]))
        return super().expand(part, quoted)

    def substitution(self, part):
        try:
            return super().substitution(part)
        except Keep:
            pass
        stmts = part.get("Stmts", [])
        if not stmts or any(part.get(k) for k in ("Backquotes", "TempFile", "ReplyVar")):
            raise Keep("command substitution")
        slot = self.slot()
        saved = self.variables.copy()
        body = self.block(stmts, False)
        self.variables = saved
        self.program.append(["capture", slot, body])
        return [[slot]]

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
                self.variables[key] = [[key]]

    def assignable(self, name):
        if (name in SPECIAL | INHERITED or name.startswith(("BASH_", "LC_", "MONITOR_",
                "TRIGGER_", "CPU_PRESSURE_", "IO_PRESSURE_", "MEMORY_PRESSURE_"))
                or name in self.arrays or not re.fullmatch(r"[a-zA-Z_]\w*", name, re.ASCII)):
            raise Keep(f"assignment to environment or shell variable {name}")

    def assignments(self, args):
        capture = False
        for i, arg in enumerate(args):
            name = arg["Name"]["Value"]
            self.assignable(name)
            if arg.get("Append") or "Index" in arg or "Array" in arg:
                raise Keep("complex assignment")
            start = len(self.program)
            value = join(self.word(arg.get("Value", {}), assignment=True))
            capture |= len(self.program) != start
            self.variables[name] = value if isinstance(value, str) else [[name]]
            step = ["set", name, value, "last" if capture else "ok"]
            if i == len(args) - 1:
                self.emit(step)
            else:
                self.program.append(step)

    def declare(self, cmd):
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
            raise Keep("dynamic array")
        self.arrays[name] = values
        self.empty_arrays.add(name)
        self.program.append(["array", name])

    def test(self, cmd):
        if cmd["Type"] == "ArithmCmd":
            expr = cmd["X"]
            if expr["Type"] != "BinaryArithm" or cmd.get("Unsigned"):
                raise Keep("arithmetic expression")
            op = expr["Op"]
            values = []
            for operand in (expr["X"], expr["Y"]):
                text = join(self.word(operand, True))
                if isinstance(text, str):
                    text = self.variables.get(text, text)
                if not isinstance(text, str) or not re.fullmatch("0|[1-9][0-9]{0,17}", text):
                    raise Keep("arithmetic operand")
                values.append(int(text))
            a, b = values
            comparisons = {">": a > b, ">=": a >= b, "<": a < b, "<=": a <= b,
                           "==": a == b, "!=": a != b}
            if op not in comparisons:
                raise Keep("arithmetic comparison")
            return ["status", int(not comparisons[op])]
        negate = False
        double = cmd["Type"] == "TestClause"
        if double:
            expr = cmd["X"]
            if expr.get("Op") == "!":
                negate = True
                expr = expr["X"]
            op = expr.get("Op")
            if expr["Type"] == "UnaryTest":
                words = [op, join(self.word(expr["X"], True))]
            elif expr["Type"] == "BinaryTest":
                left, right = (join(self.word(expr[k], True)) for k in ("X", "Y"))
                if op in ("=", "==", "!="):
                    for part in expr["Y"]["Parts"]:
                        if part["Type"] not in ("DblQuoted", "SglQuoted") and (
                                part["Type"] != "Lit" or re.search(r"[*?\\()\[]", part["Value"])):
                            raise Keep("pattern comparison")
                elif op in ("-eq", "-ne", "-gt", "-ge", "-lt", "-le"):
                    # [[ ]] would evaluate expressions, variable names and
                    # octal/hex literals using Bash arithmetic.
                    if not all(isinstance(v, str) and re.fullmatch(r"[+-]?(0|[1-9][0-9]{0,17})", v)
                               for v in (left, right)):
                        raise Keep("arithmetic double bracket operand")
                words = [left, op, right]
            else:
                raise Keep("unsupported double bracket test")
        else:
            words = self.test_words(cmd)
            if words and words[0] == "!" and len(words) in (2, 3, 4):
                negate = True
                words = words[1:]
        if len(words) == 1:
            words.insert(0, "-n")
        if len(words) == 2 and words[0] in ("-e", "-f", "-d", "-h", "-L", "-s", "-r", "-w", "-x"):
            op, path = words
            if isinstance(path, str) and path.startswith(("/dev/fd/", "/dev/std", "/proc/")):
                raise Keep("descriptor or process test")
            step = ["test", op, path]
        elif len(words) == 2 and words[0] in ("-z", "-n"):
            step = ["test", words[0], words[1]]
        elif len(words) == 3 and words[1] in ("=", "==", "!=", "-eq", "-ne", "-lt", "-le", "-gt", "-ge"):
            step = ["compare" if double else "test", words[1], words[0], words[2]]
        else:
            raise Keep("unsupported test")
        if all(isinstance(w, str) for w in words):
            if len(words) == 2 and words[0] in ("-n", "-z"):
                return ["status", int(((words[1] == "") == (words[0] == "-z")) == negate)]
            if len(words) == 3 and words[1] in ("=", "==", "!="):
                equal = words[0] == words[2]
                return ["status", int((equal != (words[1] == "!=")) == negate)]
        return ["not", [step]] if negate else step

    def branch(self, cmd):
        if not cmd.get("Cond"):
            if not cmd.get("Then"):
                self.program.append(["status", 0])
            self.sequence(cmd.get("Then", []))
            return
        cond = self.block(cmd["Cond"], False)
        if len(cond) == 1 and cond[0][0] == "status":
            if cond[0][1] == 0:
                self.program.append(["status", 0])
                self.sequence(cmd.get("Then", []))
            else:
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
                    raise Keep("complex glob")
                if any(prefix in pattern for prefix in ("[[:", "[[.", "[[=")):
                    raise Keep("locale-specific glob class")
                items.append({"glob": pattern, "dot": "dotglob" in self.options,
                              "null": "nullglob" in self.options, "shell": self.shell})
            else:
                items.extend(self.word(word))
        before = self.variables.copy()
        # A later iteration can see any assignment in the loop, including
        # assignments in functions. Read the slots on the loop back edge.
        def writes(node):
            if isinstance(node, list):
                for child in node:
                    yield from writes(child)
            elif isinstance(node, dict):
                for key, child in node.items():
                    if key == "Assigns":
                        for arg in child:
                            yield arg["Name"]["Value"]
                    elif key == "Loop" and "Name" in child:
                        yield child["Name"]["Value"]
                    else:
                        yield from writes(child)

        for key in set(writes([cmd, *self.functions.values()])):
            if key in before or self.environment(key) is not None:
                self.variables[key] = [[key]]
        self.variables[name] = [[name]]
        body = self.block(cmd.get("Do", []), self.checked)
        self.merge(before)
        self.program.append(["for", name, items, body])

    def call(self, name, args):
        if name in self.calls:
            raise Keep("recursive function")
        previous, self.params = self.params, []
        for arg in args:
            if isinstance(arg, str):
                self.params.append(arg)
            else:
                slot = self.slot()
                self.program.append(["set", slot, arg, "ok"])
                self.params.append([[slot]])
        self.calls.append(name)
        body = self.block([self.functions[name]], self.checked)
        self.calls.pop()
        self.params = previous
        self.emit(["group", body])

    def statement(self, stmt):
        self.remaining -= 1
        if self.remaining < 0:
            raise Keep("too many inlined commands")
        cmd = simple(dict(stmt, Negated=False), True)
        kind = cmd.get("Type")
        if stmt.get("Negated"):
            self.program.append(["not", self.block([dict(stmt, Negated=False)], False)])
        elif kind == "IfClause":
            self.branch(cmd)
        elif kind == "BinaryCmd":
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
            self.emit(["sub", self.block(cmd.get("Stmts", []), self.checked)])
            self.variables = before
        elif kind == "DeclClause":
            self.declare(cmd)
        elif kind in ("TestClause", "ArithmCmd"):
            self.emit(self.test(cmd))
        elif kind == "CallExpr":
            self.command(stmt, cmd)
        else:
            raise Keep("shell construct " + str(kind))

    def command(self, stmt, cmd):
        if cmd.get("Assigns"):
            if cmd.get("Args") or stmt.get("Redirs"):
                raise Keep("command-local assignment")
            self.assignments(cmd["Assigns"])
            return
        first = literal(cmd.get("Args", [{}])[0])
        if first in ("test", "[") and not stmt.get("Redirs"):
            self.emit(self.test(cmd))
            return
        words = self.arguments(cmd)
        if not words or not isinstance(words[0], str):
            raise Keep("dynamic command")
        name, *args = words
        redirects = self.redirects(stmt)
        mode = "run" if self.checked else "try"
        if name == "echo":
            self.program.append([mode, "echo", echo(args), redirects])
        elif name in (":", "true"):
            if redirects:
                self.program.append([mode, ":", "", redirects])
            else:
                self.program.append(["status", 0])
        elif name not in BUILTINS | KEYWORDS and name not in self.functions:
            self.external(words, redirects, mode)
        elif name == "exec" and args and isinstance(args[0], str) and not args[0].startswith("-"):
            self.external(args, redirects, "exec" if self.checked or not redirects else "try-exec")
        elif redirects:
            raise Keep("builtin or function redirection")
        elif name in self.functions:
            self.call(name, args)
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
        elif words in (["set", "-f"], ["set", "-o", "noglob"]) and not self.depth:
            self.options.add("noglob")
            self.program.append(["status", 0])
        else:
            raise Keep(f"builtin or keyword {name}")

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
                if op in ("check", "group", "not", "sub", "capture", "for"):
                    bounded(args[-1], depth + 1)
                elif op in ("when", "&&", "||"):
                    for body in args:
                        bounded(body, depth + 1)

        bounded(compiler.program)
        return {}, compiler.program
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, ValueError):
        raise Keep("unrecognized parser output")
