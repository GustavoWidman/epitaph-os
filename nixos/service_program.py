"""Lower shell control flow and residual word expansions to service steps."""

import re

from job_script import (BUILTINS, INHERITED, KEYWORDS, SPECIAL, Evaluator, Keep, echo, join,
                        parameter, parse, simple)
from snippets import literal


PARAMETER_OPS = ("length", ":-", "-", ":=", "=", ":+", "+", ":?", "?", "#", "##", "%", "%%", "/", "//")
ARITHMETIC_WRITES = ("++", "--", "=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^=")
FILE_TESTS = ("-e", "-f", "-d", "-h", "-L", "-s", "-r", "-w", "-x")
COMPARISONS = ("=", "==", "!=", "-eq", "-ne", "-lt", "-le", "-gt", "-ge")


def mutates(node):
    if isinstance(node, list):
        return any(map(mutates, node))
    if not isinstance(node, dict):
        return False
    return (node.get("Type") == "ArithmExp" or node.get("Op") in (":=", "=") and "Type" not in node
            or any(map(mutates, node.values())))


def is_list(word):
    return isinstance(word, list) and any(isinstance(p, list) and p[0].startswith("%") for p in word)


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

    def change(self, name, value=None):
        for names in self.recording:
            names.add(name)
        self.variables[name] = value if isinstance(value, str) else [[name]]

    def slot(self, prefix="@"):
        if self.serial >= 8192:
            raise Keep("too many temporary variables")
        self.serial += 1
        return prefix + str(self.serial)

    def charge(self, fields):
        for word in fields:
            self.space -= 1 + (len(word) if isinstance(word, str)
                               else sum(len(part) if isinstance(part, str) else 1 for part in word))
            if self.space < 0:
                raise Keep("oversized expansion")
        return fields

    def braces(self, text, depth=0):
        if depth > 16 or self.remaining <= 0:
            raise Keep("oversized brace expansion")
        start = text.find("{")
        if start < 0:
            self.remaining -= 1
            if text:
                yield text
            return
        level, last = 1, start + 1
        choices = []
        for end in range(last, len(text)):
            c = text[end]
            if c == "{":
                level += 1
            elif c == "}":
                level -= 1
                if not level:
                    break
            elif c == "," and level == 1:
                choices.append(text[last:end])
                last = end + 1
        else:
            raise Keep("unbalanced brace expansion")
        group = text[start+1:end]
        prefix, suffix = text[:start], text[end+1:]
        if choices:
            choices.append(text[last:end])
        elif span := re.fullmatch(r"(-?\d+|[a-zA-Z])\.\.(-?\d+|[a-zA-Z])(?:\.\.(-?\d+))?", group):
            letters = span[1].isalpha()
            if letters != span[2].isalpha():
                raise Keep("mixed brace range")
            start, end = map(ord if letters else int, span.group(1, 2))
            stride = max(1, abs(int(span[3] or 1))) * (1 if start <= end else -1)
            pad = max(len(span[1]), len(span[2])) if any(re.match("-?0[0-9]", x) for x in span.group(1, 2)) else 0
            choices = (chr(i) if letters else str(i).zfill(pad)
                       for i in range(start, end + (1 if stride > 0 else -1), stride))
        else:
            raise Keep("unsupported brace expansion")
        for choice in choices:
            yield from self.braces(prefix + choice + suffix, depth + 1)

    def fields(self, parts):
        pieces = []
        for part in parts:
            kind = part["Type"]
            tag = "q" if kind in ("SglQuoted", "DblQuoted") else "lit" if kind == "Lit" else "split"
            value = join(super().word({"Parts": [part]}, True))
            if tag == "lit" and any(x in value for x in ("[[:", "[[.", "[[=")):
                raise Keep("locale-specific glob class")
            pieces.append([tag, value])
        flags = sum(1 << i for i, key in enumerate(("dotglob", "nullglob", "noglob")) if key in self.options)
        slot = self.slot("%")
        self.program.append(["fields", slot, pieces, self.shell, flags])
        return self.charge([[[slot]]])

    def document(self, redirect):
        # shfmt can consume an inner delimiter that Bash takes as the
        # end of the outer document. Do not run that different parse.
        def nested(node):
            if isinstance(node, list):
                return any(map(nested, node))
            return isinstance(node, dict) and ("Hdoc" in node or any(map(nested, node.values())))

        if nested(redirect.get("Hdoc")):
            raise Keep("nested here-document")
        return super().document(redirect)

    def redirect_target(self, word):
        words = self.word(word)
        if len(words) == 1 and not is_list(words[0]):
            return words[0]
        slot = self.slot()
        self.program.append(["target", slot, words])
        return [[slot]]

    def pattern(self, word):
        parts = []
        for part in word.get("Parts", []):
            value = join(super().word({"Parts": [part]}, True))
            if part["Type"] in ("SglQuoted", "DblQuoted"):
                if isinstance(value, str):
                    value = re.sub(r"[][?*^!#%\\-]", lambda m: "\\" + m[0], value)
                else:
                    slot = self.slot()
                    self.program.append(["literal-pattern", slot, value])
                    value = [[slot]]
            parts.append(value)
        return join(parts)

    def replacement(self, word):
        # Preserve literal backslashes and ampersands until after expansion.
        # Only then do we know the text matched by the pattern.
        parts = []
        for part in word.get("Parts", []):
            kind = part["Type"]
            if kind == "Lit" and "\\" in part["Value"]:
                text = part["Value"]
                if re.search(r"\\[^\\&/]|[{}~]", text):
                    raise Keep("complex replacement escape")
                value = re.sub(r"\\([\\&/])", lambda m: "/" if m[1] == "/" else m[0], text)
            else:
                value = join(super().word({"Parts": [part]}, True))
            if kind in ("DblQuoted", "SglQuoted"):
                if isinstance(value, str):
                    value = re.sub(r"[\\&]", lambda m: "\\" + m[0], value)
                else:
                    slot = self.slot()
                    self.program.append(["literal-replacement", slot, value])
                    value = [[slot]]
            parts.append(value)
        return join(parts)

    def arithmetic(self, expr):
        kind = expr.get("Type")
        if kind == "Word":
            for part in expr.get("Parts", []):
                if "Index" in part or "[" in part.get("Value", ""):
                    raise Keep("array subscript in arithmetic")
            text = join(self.word(expr, True))
            if isinstance(text, str) and text in SPECIAL:
                raise Keep("special arithmetic variable")
            return text
        if kind == "ParenArithm":
            return join(["(", self.arithmetic(expr["X"]), ")"])
        if kind in ("UnaryArithm", "BinaryArithm"):
            op = expr["Op"]
            left = self.arithmetic(expr["X"])
            if op in ARITHMETIC_WRITES:
                if not isinstance(left, str):
                    raise Keep("dynamic arithmetic assignment")
                self.assignable(left)
            if kind == "UnaryArithm":
                return join([left, op] if expr.get("Post") else [op, " ", left])
            return join([left, " ", op, " ", self.arithmetic(expr["Y"])])
        raise Keep("unsupported arithmetic expression")

    def arithmetic_step(self, expr, slot):
        text = self.arithmetic(expr)
        # An arithmetic assignment may also change an imported variable.
        for name in self.variables:
            self.change(name)
        if isinstance(text, str):
            for name in re.findall(r"\b[a-zA-Z_]\w*\b", text, re.ASCII):
                if name not in SPECIAL:
                    self.change(name)
        return ["arith", slot, text]

    def parameter_op(self, part, name, quoted):
        exp = part.get("Exp", {})
        if part.get("Length"):
            op = "length"
        elif "Repl" in part:
            op = "//" if part["Repl"].get("All") else "/"
        else:
            op = exp.get("Op")
        if op not in PARAMETER_OPS:
            raise Keep("unsupported parameter operator")
        if any(p["Type"] == "SglQuoted" or (not quoted and p["Type"] == "DblQuoted")
                              for p in exp.get("Word", {}).get("Parts", [])):
            raise Keep("quoted default in split word")
        if op in (":=", "="):
            self.assignable(name)
            self.change(name)
        start = len(self.program)
        replacement = ""
        if "Repl" in part:
            value = self.pattern(part["Repl"].get("Orig", {}))
            replacement = self.replacement(part["Repl"].get("With", {}))
        elif op.startswith(("#", "%")):
            value = self.pattern(exp.get("Word", {}))
        elif op in ("?", ":?") and not exp.get("Word", {}).get("Parts"):
            # An explicit word which expands to nothing is an empty
            # diagnostic. Only an absent word selects Bash's default.
            value = "parameter not set" if op == "?" else "parameter null or not set"
        else:
            value = join(self.word(exp.get("Word", {}), True))
        prepare = self.program[start:]
        del self.program[start:]
        slot = self.slot()
        self.program.append(["param", slot, name, op, value, replacement, prepare, self.shell])
        return [[slot]]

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
        if not assignment and len(parts) == 1 and parts[0]["Type"] == "Lit" and "{" in parts[0]["Value"]:
            fields = []
            for text in self.braces(parts[0]["Value"]):
                fields.extend(self.word({"Parts": [{"Type": "Lit", "Value": text}]}))
            return self.charge(fields)
        start = len(self.program)
        try:
            if not assignment and "IFS" in self.variables and any(
                    p["Type"] not in ("Lit", "SglQuoted", "DblQuoted") for p in parts):
                return self.fields(parts)
            result = super().word(word, assignment)
        except Keep as error:
            if assignment or str(error) not in ("glob", "unquoted runtime expansion"):
                raise
            del self.program[start:]
            return self.fields(parts)
        return self.charge(result)

    def expand(self, part, quoted):
        name = parameter(part)
        if part["Type"] == "ArithmExp":
            slot = self.slot()
            self.program.append(self.arithmetic_step(part["X"], slot))
            return [[slot]]
        if name in ("?", "$", "0", "*"):
            slot = self.slot()
            self.program.append(["special", slot, name, (self.params or []) if name == "*" else []])
            return [[slot]]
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
            return self.lengths.get(array, str(len(self.arrays[array])))
        key = parameter(part, "Length", "Exp", "Repl")
        if key and re.fullmatch(r"[a-zA-Z_]\w*", key, re.ASCII) and key not in SPECIAL and any(
                k in part for k in ("Length", "Exp", "Repl")):
            return self.parameter_op(part, key, quoted)
        value = [["IFS"]] if name == "IFS" else super().expand(part, quoted)
        if not isinstance(value, str) and (self.snapshot or ("nounset" in self.options and name)):
            # A later expansion can mutate this name. Under nounset even
            # a read can abort before the next substitution runs.
            slot = self.slot()
            self.program.append(["set", slot, value, "last"])
            return [[slot]]
        return value

    def arguments(self, cmd):
        previous, self.snapshot = self.snapshot, mutates(cmd.get("Args", []))
        words = super().arguments(cmd)
        self.snapshot = previous
        return words

    def substitution(self, part):
        try:
            return super().substitution(part)
        except Keep:
            pass
        stmts = part.get("Stmts", [])
        if not stmts or any(part.get(k) for k in ("Backquotes", "TempFile", "ReplyVar")):
            raise Keep("command substitution")
        slot = self.slot()
        if len(stmts) == 1 and not stmts[0].get("Cmd") and stmts[0].get("Redirs"):
            if any(p["Type"] not in ("Lit", "DblQuoted", "SglQuoted") for p in stmts[0]["Redirs"][0]["Word"]["Parts"]):
                raise Keep("split file substitution")
            redirects = self.redirects(stmts[0])
            if len(redirects) != 1 or redirects[0][:2] != ["<", 0]:
                raise Keep("redirection-only substitution")
            self.program.append(["read-file", slot, redirects[0][2]])
            return [[slot]]
        saved = self.variables.copy()
        body = self.isolated(stmts, False)
        self.variables = saved
        self.program.append(["capture", slot, body])
        return [[slot]]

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

    def assignable(self, name):
        if name == "IFS":
            return
        if (name in SPECIAL | INHERITED or name.startswith(("BASH_", "LC_", "MONITOR_",
                "TRIGGER_", "CPU_PRESSURE_", "IO_PRESSURE_", "MEMORY_PRESSURE_"))
                or name in self.arrays or not re.fullmatch(r"[a-zA-Z_]\w*", name, re.ASCII)):
            raise Keep(f"assignment to environment or shell variable {name}")

    def assignments(self, args):
        begin = len(self.program)
        capture = False
        for i, arg in enumerate(args):
            name = arg["Name"]["Value"]
            self.assignable(name)
            if "Array" in arg and not self.depth and len(args) == 1:
                self.declare({"Variant": {"Value": "declare"}, "Args": [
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

    def declare(self, cmd):
        args = cmd.get("Args", [])
        variant = cmd["Variant"]["Value"]
        if variant == "declare" and args and literal(args[0].get("Value", {})) == "-x":
            variant, args = ("local" if self.calls else "export"), args[1:]
        if variant in ("local", "export") and args:
            if variant == "local" and not self.calls:
                raise Keep("local outside function")
            for arg in args:
                name = arg.get("Name", {}).get("Value", "")
                self.assignable(name)
                if any(k in arg for k in ("Append", "Array", "Index")):
                    raise Keep("complex declaration")
                value = None if arg.get("Naked") else join(self.word(arg.get("Value", {}), True))
                if variant == "local":
                    self.scopes[-1].add(name)
                self.program.append([variant, name, value])
                if variant == "local" and cmd["Variant"]["Value"] == "declare":
                    self.program.append(["export", name, None])
                self.change(name)
            return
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

    def test(self, cmd):
        previous, self.snapshot = self.snapshot, mutates(cmd)
        try:
            return self.test_step(cmd)
        finally:
            self.snapshot = previous

    def test_step(self, cmd):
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
                left = join(self.word(expr["X"], True))
                if op in ("=", "==", "!=") and any(part["Type"] not in ("DblQuoted", "SglQuoted")
                        and (part["Type"] != "Lit" or re.search(r"[*?\\()\[]", part["Value"]))
                        for part in expr["Y"]["Parts"]):
                    step = ["match", left, self.pattern(expr["Y"]), self.shell]
                    return ["not", [step]] if negate != (op == "!=") else step
                right = join(self.word(expr["Y"], True))
                if op in ("-eq", "-ne", "-gt", "-ge", "-lt", "-le"):
                    for operand in (left, right):
                        pieces = [operand] if isinstance(operand, str) else operand
                        if any(isinstance(piece, str) and "[" in piece for piece in pieces):
                            raise Keep("array subscript in arithmetic")
                        if isinstance(operand, str) and any(key in SPECIAL for key in re.findall(r"\b[a-zA-Z_]\w*\b", operand)):
                            raise Keep("special arithmetic variable")
                    for key in self.variables:
                        self.change(key)
                words = [left, op, right]
            else:
                raise Keep("unsupported double bracket test")
        else:
            original = words = self.test_words(cmd)
            if len(words) > 1:
                for i, w in enumerate(words):
                    if w in ("-v", "-R", "-O", "-G", "-N", "-t"):
                        raise Keep("unsupported test operator")
                    if w == "-o" and i + 1 < len(words):
                        # -o can also introduce a shell option query after
                        # negation, grouping or an expanded argument list.
                        arg = words[i + 1]
                        if len(words) == 3 and i == 1 and not any(map(is_list, words)):
                            continue
                        if i == 0 or not isinstance(arg, str) or re.fullmatch(r"[a-z][a-z-]+", arg):
                            raise Keep("shell option test")
            if (any(is_list(w) for w in words) or len(words) not in (1, 2, 3)
                    or any(isinstance(w, str) and w in ("(", ")", "-a", "-o") for w in words)):
                return ["test-argv", words]
            if words[0] == "!" and (len(words) == 2 or (
                    len(words) == 3 and words[1] in FILE_TESTS + ("-z", "-n"))):
                negate = True
                words = words[1:]
        if len(words) == 1:
            words.insert(0, "-n")
        if len(words) == 2 and words[0] in FILE_TESTS:
            op, path = words
            if isinstance(path, str) and path.startswith(("/dev/fd/", "/dev/std", "/proc/")):
                raise Keep("descriptor or process test")
            step = ["test", op, path]
        elif len(words) == 2 and words[0] in ("-z", "-n"):
            step = ["test", words[0], words[1]]
        elif len(words) == 3 and words[1] in COMPARISONS:
            step = ["compare" if double else "test", words[1], words[0], words[2]]
        else:
            if not double:
                return ["test-argv", original]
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
        first = literal(cmd.get("Args", [{}])[0]) if kind == "CallExpr" and cmd.get("Args") else ""
        if stmt.get("Negated"):
            self.program.append(["not", self.block([dict(stmt, Negated=False)], False)])
        elif not cmd and stmt.get("Redirs"):
            # A redirection alone opens the target and returns its status.
            self.program.append(["run" if self.checked else "try", ":", "", self.redirects(stmt)])
        elif stmt.get("Redirs") and (kind != "CallExpr" or first in self.functions
                                     or first in BUILTINS - {"echo", ":", "true", "exec"}):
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
            self.declare(cmd)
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
        first = literal(cmd["Args"][0])
        if first == "read":
            self.read(cmd)
            return
        if cmd.get("Assigns"):
            if first in BUILTINS or first in self.functions or not first:
                raise Keep("command-local assignment on builtin")
            pairs = []
            for arg in cmd["Assigns"]:
                if any(k in arg for k in ("Index", "Array", "Append")):
                    raise Keep("complex command assignment")
                name = arg["Name"]["Value"]
                if name == "PATH" and "/" not in first:
                    raise Keep("temporary search path")
                pairs.append([name, join(self.word(arg.get("Value", {}), True))])
            body = self.block([dict(stmt, Cmd=dict(cmd, Assigns=[]))], self.checked)
            self.program.append(["environment", pairs, body])
            return
        if first in ("test", "[") and not stmt.get("Redirs"):
            self.emit(self.test(cmd))
            return
        words = self.arguments(cmd)
        if not words or not isinstance(words[0], str):
            raise Keep("dynamic command")
        name, *args = words
        redirects = self.redirects(stmt)
        mode = "run" if self.checked else "try"
        if name == "printf":
            if args and args[0] == "--":
                args = args[1:]
            if not args or not isinstance(args[0], str) or args[0].startswith("-") or not re.fullmatch(
                    r"(?:[^%]|%[sdq%])*", args[0]):
                raise Keep("unsupported printf format")
            self.emit(["printf", args[0], args[1:], self.shell])
        elif name == "echo":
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
        elif words in (["set", "-f"], ["set", "-o", "noglob"]) and not self.depth:
            self.options.add("noglob")
            self.program.append(["status", 0])
        else:
            raise Keep(f"builtin or keyword {name}")

    def read(self, cmd):
        ifs = None
        assigns = cmd.get("Assigns", [])
        if assigns:
            if len(assigns) != 1 or assigns[0]["Name"]["Value"] != "IFS" or assigns[0].get("Append"):
                raise Keep("read environment")
            ifs = join(self.word(assigns[0].get("Value", {}), True))
        args = self.arguments(dict(cmd, Assigns=[]))[1:]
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
