"""Lower commands, assignments and builtins to service steps."""

import re

from job_script import BUILTINS, KEYWORDS, Keep, echo, join, parse, simple
from service_redirects import Redirects
from service_words import contains, mutates, reads
from snippets import literal


class Compiler(Redirects):
    def lines(self, stmts):
        """Bash reads a script line by line and skips the rest of a line
        after an arithmetic error in an expansion, even with errexit."""
        lines = []
        for stmt in stmts:
            if lines and b"\n" not in self.text[lines[-1][-1]["End"]["Offset"]:stmt["Pos"]["Offset"]]:
                lines[-1].append(stmt)
            else:
                lines.append([stmt])
        for index, line in enumerate(lines):
            before, start = self.variables.copy(), self.path()
            with self.nested() as body:
                self.sequence(line)
            if index + 1 < len(lines) and discards(body):
                self.merge(before)
                self.resume(start, self.path())
                body = [["line", body]]
            self.program.extend(body)

    def assignments(self, args):
        begin = len(self.program)
        capture = False
        for i, arg in enumerate(args):
            name = arg["Name"]["Value"]
            self.assignable(name)
            if "Array" in arg and not self.depth and len(args) == 1:
                self.declare_array({"Variant": {"Value": "declare"}, "Args": [
                    {"Value": {"Parts": [{"Type": "Lit", "Value": "-a"}]}}, arg]}, bare=True)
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
            with self.simple_expansion():
                value = join(self.word(self.tilde(arg.get("Value", {})), assignment=True))
            self.trace("assign", [value], name + "=")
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
        values = []
        words = [cmd["Variant"]["Value"], *(["-x"] if flagged else [])]
        with self.simple_expansion(len(args) > 1 or mutates(stmt.get("Redirs", []))):
            for arg in args:
                name = arg.get("Name", {}).get("Value", "")
                self.assignable(name)
                if any(k in arg for k in ("Append", "Array", "Index")):
                    raise Keep("complex declaration")
                value = None if arg.get("Naked") else join(self.word(self.tilde(arg.get("Value", {})), True))
                values.append((name, value))
                words.append(name if value is None else join([name, "=", value]))
        self.trace("words", words)
        redirects = self.redirects(stmt)
        with self.nested() as body:
            for name, value in values:
                if variant == "local":
                    self.scopes[-1].add(name)
                if value is not None and words[0] == "export":
                    self.trace("assign", [value], name + "=")
                self.program.append([variant, name, value])
                if variant == "local" and flagged:
                    self.program.append(["export", name, None])
                self.change(name)
        self.program.extend([["redirect", self.checked, redirects, body]] if redirects else body)

    def declare_array(self, cmd, bare=False):
        args = cmd.get("Args", [])
        if (self.depth or cmd["Variant"]["Value"] != "declare" or len(args) != 2
                or literal(args[0].get("Value", {})) != "-a" or "Array" not in args[1]
                or any(key in args[1] for key in ("Append", "Index"))):
            raise Keep("unsupported declaration")
        name = args[1]["Name"]["Value"]
        self.assignable(name)
        if self.tracing() and not bare:
            raise Keep("trace of an array declaration")
        self.trace("text", [f"{name}=({' '.join(self.unparsed(e) for e in args[1]['Array'].get('Elems', []))})"]
                   if self.tracing() else [])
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

    def statement(self, stmt):
        self.remaining -= 1
        if self.remaining < 0:
            raise Keep("too many inlined commands")
        cmd = simple(dict(stmt, Negated=False, Redirs=[]))
        kind = cmd.get("Type")
        if stmt.get("Negated"):
            self.program.append(["not", self.block([dict(stmt, Negated=False)], True)])
        elif not cmd and stmt.get("Redirs"):
            # A redirection alone opens the target and returns its status.
            # One of standard input does so in a child.
            if any(r.get("N", {}).get("Value", "0" if r["Op"].startswith("<") else "") == "0"
                   for r in stmt["Redirs"]):
                before = self.variables.copy()
                self.emit(["sub", [*self.in_child(stmt), ["status", 0]]])
                self.variables = before
            else:
                self.alone = True
                self.program.append(["run" if self.checked else "try", ":", "", self.redirects(stmt)])
                self.alone = False
        elif stmt.get("Redirs") and kind not in ("CallExpr", "DeclClause", "Subshell"):
            redirects = self.redirects(stmt)
            checked, start = self.checked, self.path()
            self.saved += 1
            body = self.block([dict(stmt, Redirs=[])], self.ignored)
            self.saved -= 1
            if not checked:
                # The body does not run if a target fails to open.
                self.resume(start, self.path())
            self.program.append(["redirect", checked, redirects, body])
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
            self.connective(cmd)
        elif kind == "ForClause":
            self.loop(cmd)
        elif kind == "FuncDecl":
            name = cmd["Name"]["Value"]
            if self.depth or name in self.functions or name in BUILTINS | KEYWORDS:
                raise Keep("conditional or repeated function definition")
            self.functions[name] = cmd["Body"]
            self.program.append(["status", 0])
        elif kind == "Block":
            self.program.append(["group", self.block(cmd.get("Stmts", []), self.ignored)])
        elif kind == "Subshell":
            before = self.variables.copy()
            saved, self.saved = self.saved, self.saved + bool(stmt.get("Redirs"))
            redirects = self.in_child(stmt)
            self.emit(["sub", [*redirects, *self.isolated(cmd.get("Stmts", []), self.ignored)]])
            self.saved = saved
            self.variables = before
        elif kind == "DeclClause":
            self.declare(stmt, cmd)
        elif kind == "ArithmCmd":
            self.emit(self.arithmetic_command(cmd))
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
        unstable = bool(cmd.get("Assigns")) or mutates(stmt.get("Redirs", []))
        with self.simple_expansion(unstable):
            words = self.arguments(cmd)
        if not words or not isinstance(words[0], str):
            raise Keep("dynamic command")
        name, *args = words
        if name == "[":
            if literal(cmd["Args"][-1]) != "]":
                raise Keep("malformed test")
            args = args[:-1]
        with self.simple_expansion():
            pairs = self.temporary(cmd.get("Assigns", []), name)
        self.trace("words", words)
        if name not in BUILTINS | KEYWORDS and name not in self.functions:
            self.external(words, stmt, pairs)
            return
        if name == "exec" and not args:
            self.open(stmt)
            return
        self.alone = name in ("echo", ":", "true", "read")
        redirects = self.redirects(stmt)
        self.alone = False
        checked, start = self.checked, self.path()
        self.saved += bool(redirects)
        with self.nested() as body:
            own = name in ("echo", ":", "true", "exec")
            self.builtin(name, args, redirects if own else [], pairs)
        self.saved -= bool(redirects)
        if redirects and not own:
            body = [["redirect", checked, redirects, body]]
            if not checked:
                self.resume(start, self.path())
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
            value = join(self.word(self.tilde(arg.get("Value", {})), True))
            self.trace("assign", [value], key + "=")
            pairs.append([key, value])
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
            self.program.append(["exec" if self.checked or not redirects else "try-exec",
                                 self.resolve(args[0]), args, *([redirects] if redirects else [])])
        elif name in self.functions:
            self.call(name, args)
        elif name == "set":
            self.set_options(args)
        elif name == "shopt":
            self.shopt(args)
        elif name in ("break", "continue"):
            self.jump(name, args)
        elif name == "return" and self.calls and (not args or len(args) == 1 and isinstance(args[0], str)
                                                 and re.fullmatch("-?[0-9]{1,9}", args[0])):
            self.leave(args)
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
            self.dead = True
            self.program.append(["exit", *[int(arg) % 256 for arg in args]])
        elif name == "umask" and len(args) == 1 and isinstance(args[0], str) and re.fullmatch("0?[0-7]{3}", args[0]):
            self.program.append(["umask", int(args[0], 8)])
        elif name == "cd" and len(args) == 1 and isinstance(args[0], str) and not args[0].startswith("-"):
            if not args[0] or any(part in (".", "..") for part in args[0].split("/")):
                raise Keep("unsupported logical cd path")
            self.emit(["cd", args[0]])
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

    def external(self, argv, stmt, pairs):
        path = self.resolve(argv[0])
        if pairs and reads(stmt.get("Redirs", []), {key for key, _ in pairs}):
            raise Keep("redirect depends on a command-local assignment")
        redirects = self.forked_redirects(stmt)
        if redirects is None:
            before = self.variables.copy()
            # The group keeps this from becoming the exec of a subshell.
            step = ["sub", [*self.in_child(stmt), ["group", [["try", path, argv]]]]]
            self.variables = before
            if self.checked:
                step = ["check", [step]]
        else:
            step = ["run" if self.checked else "try", path, argv, *([redirects] if redirects else [])]
        self.program.append(["environment", pairs, [step]] if pairs else step)


def discards(steps):
    """Whether an arithmetic error can end the line of these steps."""
    return any(step[0] == "arith" and len(step) == 3 and step[1] is not None or step[0] == "param" and step[3] in (":", "::")
               or any(discards(part) for part in step if isinstance(part, list) and part and all(
                   isinstance(child, list) and child for child in part))
               for step in steps)


def compile_program(text, shell, environment, coreutils, resolve):
    try:
        stmts, options = parse(text, shell)
        compiler = Compiler(text, environment, coreutils, options, resolve, shell)
        compiler.lines(stmts)

        def bounded(steps, depth=0):
            if depth > 16:
                raise Keep("deeply nested program at line " + str(stmts[0]["Pos"]["Line"]))
            for index, (op, *args) in enumerate(steps):
                if op == "exec" and index + 1 != len(steps):
                    raise Keep("non-final exec at line " + str(stmts[0]["Pos"]["Line"]))
                if op == "param":
                    bounded(args[-2], depth + 1)
                elif op in ("check", "group", "not", "sub", "capture", "for", "function",
                            "environment", "redirect", "assign", "line"):
                    bounded(args[-1], depth + 1)
                elif op in ("when", "&&", "||", "while", "until", "pipe"):
                    for body in (args[1] if op == "pipe" else args):
                        bounded(body, depth + 1)

        bounded(compiler.program)
        return {}, compiler.program
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, ValueError):
        raise Keep("unrecognized parser output")
