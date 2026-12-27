"""Lower commands, assignments and builtins to service steps."""

from collections import Counter
import re

from job_script import BUILTINS, KEYWORDS, Keep, echo, join, parse, simple, statements
from service_arrays import READERS, dynamic_arrays
from service_flow import discards
from service_options import ERROR_TRAP
from service_traps import Traps
from service_words import contains, mutates, reads
from snippets import literal


class Compiler(Traps):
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
            if name in self.dynamic and "Array" in arg and "Index" not in arg and len(args) == 1:
                self.assign_array(arg, name)
                return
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
                # The value of the next one can still read the status.
                self.program.append([*step[:3], "last"])

    def declare(self, stmt, cmd):
        args = cmd.get("Args", [])
        variant = cmd["Variant"]["Value"]
        flagged = variant == "declare" and args and literal(args[0].get("Value", {})) == "-x"
        if flagged:
            variant, args = ("local" if self.calls else "export"), args[1:]
        if variant == "declare" and args and not any("Name" not in arg or "Array" in arg for arg in args):
            variant = "local" if self.calls else "plain"
        if variant not in ("local", "export", "plain") or not args:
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
                if arg.get("Naked") and name in ("HOME", "PATH"):
                    raise Keep("declaration of an inherited name")
                value = None if arg.get("Naked") else join(self.word(self.tilde(arg.get("Value", {})), True))
                values.append((name, value))
                words.append(name if value is None else join([name, "=", value]))
        self.trace("words", words)
        redirects = self.redirects(stmt)
        if redirects and self.caught:
            raise Keep("redirected declaration with a trap")
        with self.nested() as body:
            for name, value in values:
                if variant == "local":
                    self.scopes[-1].add(name)
                if value is not None and words[0] == "export":
                    self.trace("assign", [value], name + "=")
                if variant == "plain":
                    # Declaring a name without a value does nothing to it.
                    self.program.append(["status", 0] if value is None else ["set", name, value, "ok"])
                    if value is None:
                        continue
                else:
                    self.program.append([variant, name, value])
                if variant == "local" and flagged:
                    self.program.append(["export", name, None])
                self.change(name, value)
        self.program.extend([["redirect", self.checked, redirects, body]] if redirects else body)

    def statement(self, stmt):
        outer, self.spawned = self.spawned, False
        start = len(self.program)
        self.command_steps(stmt)
        if self.spawned:
            body = self.program[start:]
            del self.program[start:]
            self.program.append(["processes", body])
        self.spawned = outer

    def command_steps(self, stmt):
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
                step = ["sub", [*self.in_child(stmt), ["status", 0]]]
                self.variables = before
                self.emit(step)
            else:
                self.alone = True
                self.attempt(":", "", self.redirects(stmt))
                self.alone = False
        elif stmt.get("Redirs") and kind not in ("CallExpr", "DeclClause", "Subshell"):
            self.compound(stmt)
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
            if self.ending or name in BUILTINS | KEYWORDS:
                raise Keep("function definition")
            self.functions[name] = cmd["Body"]
            self.texts[id(cmd["Body"])] = self.text
            self.program.append(["status", 0])
        elif kind == "Block":
            self.program.append(["group", self.block(cmd.get("Stmts", []), self.ignored)])
        elif kind == "Subshell":
            before = self.variables.copy()
            saved, self.saved = self.saved, self.saved + bool(stmt.get("Redirs"))
            redirects = self.in_child(stmt)
            step = ["sub", [*redirects, *self.isolated(cmd.get("Stmts", []), self.ignored)]]
            self.saved = saved
            self.variables = before
            self.emit(step)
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
        if name in ("source", "."):
            self.source_file(stmt, cmd)
            return
        self.alone = name in ("echo", ":", "true", "read")
        redirects = self.redirects(stmt)
        self.alone = False
        checked, start = self.checked, self.path()
        own = name in ("echo", ":", "true", "exec")
        # The redirects of a builtin end before its status counts.
        inside = not redirects or own or name in self.functions
        # Redirects of a function count as part of its call.
        whole = bool(redirects) and name in self.functions and self.caught
        if whole and checked:
            raise Keep("redirected function with a trap")
        if whole:
            self.options.switch(ERROR_TRAP, False)
        ignored, self.ignored = self.ignored, self.ignored or not inside
        self.saved += bool(redirects)
        with self.nested() as body:
            self.builtin(name, args, redirects if own else [], pairs)
        self.saved -= bool(redirects)
        self.ignored = ignored
        if whole:
            self.options.switch(ERROR_TRAP, True)
        if redirects and not own:
            if name in self.functions and self.trapped and checked:
                raise Keep("redirected function with a trap")
            step = ["redirect", checked and inside, redirects, body]
            if not checked:
                self.resume(start, self.path())
            if whole or not inside:
                self.emit(step)
                return
            body = [step]
        self.program.extend(body)

    def source_file(self, stmt, cmd):
        """Lower the commands of another file in place of the command."""
        file = cmd.get("Sourced")
        if (not file or stmt.get("Redirs") or cmd.get("Assigns") or self.calls or self.loops or self.ignored
                or self.ending or self.trapped or self.armed):
            raise Keep("builtin or keyword source")
        text, self.text = self.text, file["Text"].encode()
        with self.nested() as body:
            self.sequence(file["Stmts"])
        self.text = text
        if discards(body):
            raise Keep("line skipped in another file")
        self.emit(["group", body or [["status", 0]]])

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
        if name in ("test", "["):
            self.emit(self.test_command(args))
        elif name in READERS:
            self.read_array(args)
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
            self.attempt("echo", echo(args), redirects)
        elif name in (":", "true"):
            if redirects:
                self.attempt(":", "", redirects)
            else:
                self.program.append(["status", 0])
        elif name == "exec" and args and isinstance(args[0], str) and not args[0].startswith("-"):
            path = self.resolve(args[0])
            if not redirects:
                self.program.append(["exec", path, args])
            elif self.caught:
                self.emit(["try-exec", path, args, redirects])
            else:
                self.program.append(["exec" if self.checked else "try-exec", path, args, redirects])
        elif name in self.functions:
            self.call(name, args)
        elif name == "set":
            self.set_options(args)
        elif name == "shopt":
            self.shopt(args)
        elif name in ("break", "continue"):
            self.jump(name, args)
        elif name == "return" and self.calls:
            self.leave(args)
        elif name == "exit":
            self.exit(args)
        elif name == "trap":
            self.trap(args)
        elif name == "unset" and args:
            for key in args:
                if not isinstance(key, str):
                    raise Keep("dynamic unset")
                if key in self.functions or key in ("HOME", "PATH"):
                    raise Keep("unset function or search path")
                if self.scopes and key not in self.scopes[-1] and any(key in scope for scope in self.scopes):
                    # The variable of an outer scope comes back.
                    raise Keep("unset of a caller's local variable")
                self.assignable(key)
                self.change(key)
                self.program.append(["unset", key])
        elif name == "false":
            self.emit(["status", 1])
        elif name == "umask" and len(args) == 1 and isinstance(args[0], str) and re.fullmatch("0?[0-7]{3}", args[0]):
            self.program.append(["umask", int(args[0], 8)])
        elif name == "cd" and len(args) == 1 and isinstance(args[0], str) and not args[0].startswith("-"):
            if not args[0] or any(part in (".", "..") for part in args[0].split("/")):
                raise Keep("unsupported logical cd path")
            self.emit(["cd", args[0]])
        else:
            raise Keep(f"builtin or keyword {name}")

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
        else:
            step = ["try", path, argv, *([redirects] if redirects else [])]
            if not pairs:
                self.attempt(*step[1:])
                return
            if not self.caught:
                with self.nested() as body:
                    self.attempt(*step[1:])
                self.program.append(["environment", pairs, body])
                return
        self.emit(["environment", pairs, [step]] if pairs else step)


def repeated_functions(node):
    """The names with more than one definition."""
    names = Counter()

    def visit(node):
        if isinstance(node, list):
            for child in node:
                visit(child)
        elif isinstance(node, dict):
            if node.get("Type") == "FuncDecl":
                names[node["Name"]["Value"]] += 1
            visit(list(node.values()))

    visit(node)
    return {name for name, count in names.items() if count > 1}


def attach_sources(node, read):
    """Parse the files which the script reads commands from."""
    if isinstance(node, list):
        for child in node:
            attach_sources(child, read)
    elif isinstance(node, dict):
        for child in list(node.values()):
            if isinstance(child, (dict, list)):
                attach_sources(child, read)
        args = node.get("Args", []) if node.get("Type") == "CallExpr" else []
        if len(args) == 2 and literal(args[0]) in ("source", ".") and (path := literal(args[1])).startswith("/"):
            text = read(path)
            node["Sourced"] = {"Text": text, "Stmts": statements(text)}


def bounded(steps, depth=0):
    """Keep a program which the interpreter would not take."""
    if depth > 16:
        raise Keep("deeply nested program")
    for index, (op, *args) in enumerate(steps):
        if op == "exec" and index + 1 != len(steps):
            raise Keep("non-final exec")
        if op in ("trap", "error-trap"):
            bounded(args[0] or [], depth + 1)
        elif op == "param":
            bounded(args[-2], depth + 1)
        elif op in ("check", "group", "not", "sub", "capture", "for", "function",
                    "environment", "redirect", "redirect-caught", "caught", "assign", "line", "process", "processes"):
            bounded(args[-1], depth + 1)
        elif op in ("when", "&&", "||", "while", "until", "pipe"):
            for body in (args[1] if op == "pipe" else args):
                bounded(body, depth + 1)


def compile_program(text, shell, environment, coreutils, resolve, read, *, script=None):
    """Lower a service script. `script` has the differences of another kind
    of script, see activation_script."""
    try:
        stmts, options = script.parse(text, shell) if script else parse(text, shell)
        attach_sources(stmts, read)
        for numeric in (True, False):
            compiler = Compiler(text, environment, coreutils, set(options), resolve, shell, numeric)
            if script:
                compiler.opaque = script.opaque
                compiler.absent = script.absent
            compiler.declare_dynamic(dynamic_arrays(stmts))
            compiler.repeated = repeated_functions(stmts)
            compiler.lines(stmts)
            compiler.finish_traps()
            if not compiler.assumed & compiler.loose:
                break

        try:
            bounded(compiler.program)
        except Keep as error:
            raise Keep(f"{error} at line {stmts[0]['Pos']['Line']}")
        return {}, compiler.program
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, ValueError):
        raise Keep("unrecognized parser output")
