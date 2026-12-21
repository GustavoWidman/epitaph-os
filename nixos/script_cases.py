"""Generate service scripts by composing words and finite control flow."""

import json
import random

from snippets import parse_bash


class Grammar:
    def __init__(self, seed):
        self.rng = random.Random(seed)

    def word(self, depth=2):
        pick = self.rng.choice
        if depth and self.rng.randrange(3) == 0:
            child = self.word(depth - 1)
            kind = self.rng.randrange(4)
            if kind == 0:
                return "$" + "{x" + pick(["-", ":-", "+", ":+", "=", ":="]) + child + "}"
            if kind == 1:
                return "$(" + self.statement(depth - 1) + "\n)"
            if kind == 2:
                return "pre" + child + '"post"'
            return child + self.word(depth - 1)
        return pick(["a", "2", "''", "'p q'", '"$x"', "$x", '"$?"', "$?", "$#", "$1", '"$@"',
                     "$(<a)", "$(echo 2)", "$((n + 1))", "{a,b}", "a*", "[aZ]", "dir/*",
                     "$" + "{x:-word}", "$" + "{x%a}", "$" + "{#x}", '"$i"', "0x10"])

    def statement(self, depth):
        pick = self.rng.choice
        if depth and self.rng.randrange(2):
            left = self.statement(depth - 1)
            right = self.statement(depth - 1)
            # Drain the pipe before the consumer body. Otherwise an early
            # reader exit races the writer and makes SIGPIPE unpredictable.
            # Newlines also terminate here-documents in compound lists.
            return pick([f"if {left}\nthen {right}\nelse echo $?\nfi",
                         f"for i in {self.word(depth - 1)}; do {left}\n{right}\ndone",
                         f"while read -r i; do {left}\n{right}\ndone <<<line",
                         f"until true; do {left}\ndone",
                         f"{{ {left}\n}} && {{ {right}\n}}",
                         f"{{ {left}\n}} || {{ {right}\n}}",
                         f"( {left}\n{right}\n)", f"! {{ {left}\n{right}\n}}",
                         f"{{ {left}\n}} | {{ while read -r line; do :; done; {right}\n}}",
                         f"y=$( {left}\n{right}\n); echo \"$y\""])
        a, b = self.word(depth), self.word(depth)
        op = pick(["=", "!=", "-eq", "-lt"])
        return pick([
            f"printf '<%s>\\n' {a} {b}", f"echo {a} {b}", f"tool {a}",
            f"[ {a} {op} {b} ]", f"test {a} {op} {b}", f"[[ {a} {op} {b} ]]",
            f"[ -n {a} ]", f"test -f {a}", f"case {a} in {b}) echo hit;; *) echo miss;; esac",
            f"for i in {a}; do echo \"$i\"; done", f"x={a}; echo \"$x\"",
            f"local x={a}; echo \"$x\"", f"export x={a}; echo \"$x\"",
            f"x={a} tool env", f"echo data >{a}", f"read -r i <<<{a}; echo \"$i\"",
            f"read -r i <<END\n{a}\nEND\necho \"$i\"", "f one 'two words'",
            f"echo {a} | while read -r i; do :; done", f"printf '%q' {a}", f"exec tool {a}",
            "return 3", "break", "continue", "exit 4", "false", "true",
            "((n += 1))", "echo $?", "tool fail", "echo err >&2",
        ])

    def script(self):
        pick = self.rng.choice
        header = pick(["", "#strict\n"])
        value = pick(["''", "1", "010", "08", "0x10", "'a b'", "'a*'", "a", "'a:b'", "$(echo 1)"])
        setup = pick([f"x={value}", f"export x={value}", "unset x", f"x={value}"])
        statements = [setup, "n=2", "i=one"]
        if self.rng.randrange(3) == 0:
            statements.append("f() { " + self.statement(1).replace("f one 'two words'", "echo \"$@\"") + "\n}")
            statements.append(pick(["f a b", "for i in a b; do f \"$i\"; done", "if f a; then echo yes; fi"]))
        statements.extend(self.statement(self.rng.randrange(3)) for _ in range(self.rng.randint(1, 3)))
        return header + "\n".join(statements)


def shrink(body, fails):
    """Delete whole statements, including nested ones, while the mismatch remains."""
    def spans(node):
        if isinstance(node, list):
            for child in node:
                yield from spans(child)
        elif isinstance(node, dict):
            for stmt in node.get("Stmts", []):
                yield stmt["Pos"]["Offset"], stmt["End"]["Offset"]
            for child in node.values():
                yield from spans(child)

    while True:
        parsed = parse_bash(body + "\n")
        if parsed.returncode:
            return body
        for start, end in spans(json.loads(parsed.stdout)):
            candidate = body[:start] + body[end:]
            if candidate != body and fails(candidate):
                body = candidate
                break
        else:
            return body
