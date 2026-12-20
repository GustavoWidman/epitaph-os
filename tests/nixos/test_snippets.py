import unittest

from snippets import groups


class Snippets(unittest.TestCase):
    def plan(self, *parts):
        snippets = [dict(name=str(i), text=text, native=i == 1)
                    for i, text in enumerate(parts)]
        return groups(snippets, {s["name"]: "extra" for s in snippets if not s["native"]})[0]

    def test_independent(self):
        self.assertEqual(self.plan("echo ready", "x=one", "touch /run/ok"),
                         [["0"], ["1"], ["2"]])

    def test_reader(self):
        self.assertEqual(self.plan("echo ready", "x=one", 'echo "$x"'), [["0"], ["1", "2"]])
        self.assertEqual(self.plan("x=one", "echo middle", 'echo "$x"'), [["0", "1", "2"]])
        self.assertEqual(self.plan("f() { echo hi; }", "f", "true"), [["0", "1"], ["2"]])

    def test_underscore(self):
        for text in ("for _ in 1 2 3; do true && break; done", "_=local",
                     'echo ready; echo "$_"', 'true && echo "$_"'):
            self.assertEqual(self.plan("echo earlier", "true", text), [["0"], ["1"], ["2"]], text)
        self.assertEqual(self.plan("echo earlier", "true", 'echo "$_"'), [["0"], ["1", "2"]])

    def test_unknown_read(self):
        for text in ('eval "$x"', 'source "$path"', 'echo "${!name}"', '"$cmd"', "declare -n p=x"):
            self.assertEqual(self.plan("true", "echo middle", text), [["0"], ["1"], ["2"]], text)
            self.assertEqual(self.plan("true", "x=one", text), [["0"], ["1", "2"]], text)
            self.assertEqual(self.plan("x=true", "echo middle", text), [["0", "1", "2"]], text)

    def test_ambient(self):
        for text in ("trap true EXIT", "cd /", "shopt -s nullglob", "umask 077", "set -u",
                     "alias a=true", "export x=one", "exec 3>/dev/null"):
            self.assertEqual(self.plan("true", text, "echo middle", "true"),
                             [["0"], ["1", "2", "3"]], text)
        self.assertEqual(self.plan("true", "(cd /; exit 0)", "true"), [["0"], ["1"], ["2"]])

    def test_subshell_export(self):
        self.assertEqual(self.plan("x=one", "y=two", "(export HOME=/var/empty PATH='')", 'echo "$HOME"'),
                         [["0"], ["1"], ["2"], ["3"]])
        for text in ('(export z="$x")', "(export x)", "(export x+=more)"):
            self.assertEqual(self.plan("unrelated=1", "x=one", text, "true"),
                             [["0"], ["1", "2"], ["3"]], text)

    def test_declarations(self):
        self.assertEqual(self.plan("x=one", "y=two", 'f() { local z="$y"; echo "$z"; }', "f"),
                         [["0"], ["1", "2", "3"]])
        self.assertEqual(self.plan("declare a=1 b=2", 'echo "$c"', "true"),
                         [["0"], ["1"], ["2"]])
        self.assertEqual(self.plan("declare a=1 b=2", "true", 'echo "$b"'), [["0", "1", "2"]])
        for text in ("export x=one", "declare -x x=one"):
            self.assertEqual(self.plan("unrelated=1", text, "true", "true"),
                             [["0"], ["1", "2", "3"]], text)

    def test_unknown_declarations(self):
        for text in ("declare -n ref=value", 'declare "$name=1"', "declare -i value=other",
                     "declare -p", "declare x[0]=one"):
            self.assertEqual(self.plan("a=one", "true", text, 'echo "$b"'),
                             [["0", "1", "2", "3"]], text)

    def test_unknown_write(self):
        for text in ('read "$name"', 'printf -v "$name" value'):
            self.assertEqual(self.plan(text, "echo middle", 'echo "$x"', "true"),
                             [["0", "1", "2"], ["3"]], text)
            self.assertEqual(self.plan(text, "echo middle", 'echo "$systemConfig"'),
                             [["0"], ["1"], ["2"]], text)

    def test_parse_failure(self):
        self.assertEqual(self.plan("x=true", "echo middle", "if"), [["0", "1", "2"]])

    def test_transitive(self):
        snippets = [
            dict(name="first", native=True, text="x=first"),
            dict(name="second", native=True, text='y="$x"'),
            dict(name="reader", native=False, text='echo "$y"'),
            dict(name="alone", native=False, text='echo "$systemConfig"'),
        ]
        ordered, _ = groups(snippets, {"reader": "extra", "alone": "extra"})
        self.assertEqual(ordered, [["first", "second", "reader"], ["alone"]])

    def test_accounts(self):
        names = ["agenixNewGeneration", "agenixInstall", "users", "agenixChown", "binsh", "etc"]
        snippets = [dict(name=name, native=True, text="true") for name in names]
        ordered, reasons = groups(snippets, {"users": "mutable"})
        self.assertEqual(ordered, [names[:4], ["binsh"], ["etc"]])
        self.assertEqual(set(reasons), set(names) - {"binsh"})
