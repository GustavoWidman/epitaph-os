"""Lower shell tests and arithmetic to service steps."""

import re

from job_script import SPECIAL, Keep, join
from service_words import Words, is_list, mutates


ARITHMETIC_WRITES = ("++", "--", "=", "+=", "-=", "*=", "/=", "%=", "<<=", ">>=", "&=", "|=", "^=")
FILE_TESTS = ("-e", "-f", "-d", "-h", "-L", "-s", "-r", "-w", "-x")
COMPARISONS = ("=", "==", "!=", "-eq", "-ne", "-lt", "-le", "-gt", "-ge")


class Tests(Words):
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
