"""Lower shell tests and arithmetic to service steps."""

import re

from job_script import SPECIAL, Keep, join
from service_words import Words, contains, is_list, mutates
from snippets import literal


ARITHMETIC_WRITES = ("++", "--", "=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^=")
FILE_TESTS = ("-e", "-f", "-d", "-h", "-L", "-s", "-r", "-w", "-x")
# These have no step of their own, but the interpreter knows them.
RARE_TESTS = ("-b", "-c", "-p", "-S", "-g", "-u", "-k", "-O", "-G", "-nt", "-ot", "-ef")
COMPARISONS = ("=", "==", "!=", "-eq", "-ne", "-lt", "-le", "-gt", "-ge")


def writes(expr):
    return expr.get("Op") in ARITHMETIC_WRITES or any(
        writes(expr[side]) for side in ("X", "Y") if isinstance(expr.get(side), dict))


def operands(expr):
    """Pairs of a connective and the operand behind it. The parser joins
    them all from the right, even to a negation of the first one."""
    if expr["Type"] == "BinaryTest" and expr["Op"] in ("&&", "||"):
        (_, first), *rest = operands(expr["Y"])
        return [*operands(expr["X"]), (expr["Op"], first), *rest]
    if expr["Type"] == "UnaryTest" and expr["Op"] == "!":
        (_, first), *rest = operands(expr["X"])
        return [(None, dict(expr, X=first)), *rest]
    return [(None, expr)]


def connected(expr):
    """Join the operands like Bash, which joins those of && first."""
    groups = []
    for op, operand in operands(expr):
        if op == "&&":
            groups[-1] = {"Type": "BinaryTest", "Op": op, "X": groups[-1], "Y": operand}
        else:
            groups.append(operand)
    result = groups.pop(0)
    for group in groups:
        result = {"Type": "BinaryTest", "Op": "||", "X": result, "Y": group}
    return result


class Tests(Words):
    # The slot for $? of the operands of the current test.
    before = None

    def arithmetic(self, expr, words):
        """Check an expression and expand its words, noting their extent."""
        kind = expr.get("Type")
        if kind == "Word":
            for part in expr.get("Parts", []):
                if "Index" in part and not part.get("Length") or "[" in part.get("Value", ""):
                    raise Keep("array subscript in arithmetic")
            text = join(self.word(expr, True))
            if isinstance(text, str) and text in SPECIAL:
                raise Keep("special arithmetic variable")
            if isinstance(text, str) and text in self.arrays:
                raise Keep("array in arithmetic")
            words.append((expr["Pos"]["Offset"], expr["End"]["Offset"], text))
            return text
        if kind == "ParenArithm":
            self.arithmetic(expr["X"], words)
            return None
        if kind in ("UnaryArithm", "BinaryArithm"):
            left = self.arithmetic(expr["X"], words)
            if expr["Op"] in ARITHMETIC_WRITES:
                if not isinstance(left, str):
                    raise Keep("dynamic arithmetic assignment")
                self.assignable(left)
            if kind == "BinaryArithm":
                self.arithmetic(expr["Y"], words)
            return None
        raise Keep("unsupported arithmetic expression")

    def arithmetic_text(self, node):
        if node.get("Unsigned") or node.get("Bracket"):
            raise Keep("unsupported arithmetic expression")
        at = node["Left"]["Offset"] + (3 if node["Type"] == "ArithmExp" else 2)
        return self.arithmetic_span(node["X"], at, node["Right"]["Offset"])

    def offset(self, expr):
        """The offset or length of a substring."""
        if writes(expr):
            raise Keep("assignment in a substring expression")
        return self.arithmetic_span(expr, expr["Pos"]["Offset"], expr["End"]["Offset"])

    def arithmetic_span(self, expr, at, stop):
        """Bash expands an expression in place and keeps its spacing."""
        words = []
        self.arithmetic(expr, words)
        pieces = []
        for start, end, text in [*words, (stop, None, "")]:
            pieces += [self.text[at:start].decode().replace("\\\n", ""), text]
            at = end
        return join(pieces)

    def arithmetic_step(self, node, slot):
        text = self.arithmetic_text(node)
        if slot is None:
            self.trace("text", [join([text, " ))"])], "(( ")
        # An arithmetic assignment may also change an imported variable.
        for name in self.variables:
            self.change(name)
        if isinstance(text, str):
            for name in re.findall(r"\b[a-zA-Z_]\w*\b", text, re.ASCII):
                if name not in SPECIAL:
                    self.change(name)
        return ["arith", slot, text]

    def arithmetic_command(self, cmd):
        if not self.tracing():
            start = len(self.program)
            try:
                return self.constant_comparison(cmd)
            except Keep:
                del self.program[start:]
        return self.arithmetic_step(cmd, None)

    def constant_comparison(self, cmd):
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

    def test(self, cmd):
        with self.simple_expansion(mutates(cmd)):
            expr = connected(cmd["X"])
            text = self.text[cmd["Pos"]["Offset"]:cmd["End"]["Offset"]]
            # Every operand sees the status in front of the test, unless a
            # substitution in an earlier one replaces it.
            several = b"&&" in text or b"||" in text
            before, self.before = self.before, self.slot() if several and (
                b"?" in text or contains(cmd, "CmdSubst")) else None
            step = self.condition(expr)
            self.before = before
            return step

    def operand(self, word):
        return join(self.word(self.tilde(word), True))

    def condition(self, expr, negate=False):
        """Lower the operands of a test, which Bash expands when it gets
        to them."""
        kind = expr["Type"]
        if kind == "ParenTest":
            step = self.condition(connected(expr["X"]))
            return ["not", [step]] if negate else step
        if kind == "UnaryTest" and expr["Op"] == "!":
            return self.condition(expr["X"], not negate)
        if kind == "BinaryTest" and expr["Op"] in ("&&", "||"):
            with self.nested() as left:
                left.append(self.condition(expr["X"]))
            before = self.variables.copy()
            with self.nested() as right:
                if self.before:
                    right.append(["restore-status", self.before])
                right.append(self.condition(expr["Y"]))
            self.merge(before)
            return [expr["Op"], left, right]
        step = self.test_step(expr, negate)
        if self.before:
            self.program.append(["special", self.before, "?", []])
        return step

    def test_step(self, expr, negate):
        op = expr.get("Op")
        head = "[[ ! " if negate else "[[ "
        # shfmt reports -h as -L. A trace shows the operator as written.
        written = re.match(rb"\S+", self.text[expr["OpPos"]["Offset"]:])[0].decode() if op else ""
        if expr["Type"] == "Word":
            words = ["-n", self.operand(expr)]
            self.trace("cond", words, head)
        elif expr["Type"] == "UnaryTest":
            words = [op, self.operand(expr["X"])]
            self.trace("cond", [written, words[1]], head)
        elif expr["Type"] == "BinaryTest":
            left = self.operand(expr["X"])
            if op in ("=", "==", "!=") and (self.tracing() or any(part["Type"] not in ("DblQuoted", "SglQuoted")
                    and (part["Type"] != "Lit" or re.search(r"[*?\\()\[]", part["Value"]))
                    for part in expr["Y"]["Parts"])):
                pattern = self.pattern(expr["Y"])
                self.trace("cond", [left, written, pattern], head)
                step = ["match", left, pattern, self.shell, True]
                return ["not", [step]] if negate != (op == "!=") else step
            right = self.regex(expr["Y"]) if op == "=~" else self.operand(expr["Y"])
            self.trace("cond", [left, written, right], head)
            if op in ("<", ">", "=~"):
                step = ["regex", left, right, self.shell] if op == "=~" else ["order", op, left, right, self.shell]
                return ["not", [step]] if negate else step
            if op in ("-eq", "-ne", "-gt", "-ge", "-lt", "-le"):
                for operand in (left, right):
                    pieces = [operand] if isinstance(operand, str) else operand
                    if any(isinstance(piece, str) and "[" in piece for piece in pieces):
                        raise Keep("array subscript in arithmetic")
                    if isinstance(operand, str) and any(key in SPECIAL or key in self.arrays for key in re.findall(r"\b[a-zA-Z_]\w*\b", operand)):
                        raise Keep("special arithmetic variable")
                for key in self.variables:
                    self.change(key)
            words = [left, op, right]
        else:
            raise Keep("unsupported double bracket test")
        if op in RARE_TESTS:
            step = ["test-argv", words]
            return ["not", [step]] if negate else step
        return self.simple_test(words, negate, True)

    def regex(self, word):
        """A sequence of characters and bracket expressions, which may
        repeat, is worth a matcher. Other expressions stay with Bash."""
        text = "".join(literal({"Parts": [part]}) or "(" for part in word["Parts"])
        member = r"[A-Za-z0-9_.,:@%+/= -]"
        atom = rf"(?:[A-Za-z0-9_,:@%/=.-]|\[\^?{member}+\])[*+?]?"
        if not re.fullmatch(rf"\^?(?:{atom})+\$?", text) or any(
                first > last for first, last in re.findall("([^]])-([^]])", text)):
            raise Keep("unsupported regular expression")
        return text

    def test_command(self, words):
        original = words = list(words)
        negate = False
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
        return self.simple_test(words, negate, False, original)

    def simple_test(self, words, negate, double, original=()):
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
