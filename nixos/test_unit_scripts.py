"""Exercise the installed Exec syntax and the decision to keep a wrapper."""

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from unit_scripts import Closure, PHASES, rewrite


SHELL = "/nix/store/bash/bin/bash"
PLAIN = f"#!{SHELL}\nset -e\n\n"
STRICT = f'#!{SHELL}\nset -o errexit\nset -o nounset\nset -o pipefail\n\nexport PATH="$PATH"\n\n'


class UnitScripts(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name).resolve()
        self.bin = self.store / "pkg/bin"
        self.bin.mkdir(parents=True)
        self.tool = self.bin / "tool"
        self.tool.touch(mode=0o755)

    def check(self, body, expected=None, *, reason=None, key="ExecStartPre",
              flags="", settings="", header=PLAIN, tail=""):
        name = "example-" + PHASES[key]
        package = self.store / f"hash-unit-script-{name}"
        wrapper = package / "bin" / name
        wrapper.parent.mkdir(parents=True, exist_ok=True)
        wrapper.write_text(header + body + "\n")
        wrapper.chmod(0o755)
        closure = Closure([package, self.bin.parent])
        prefix = f'[Service]\nEnvironment="PATH={self.bin}"\n{settings}'
        unit = f"{prefix}{key}={flags}{wrapper}{tail}\n"
        actual, kept = rewrite(unit, SHELL, closure, "/store/true")
        if reason:
            self.assertEqual(actual, unit)
            self.assertEqual(kept, [(PHASES[key], reason)])
        else:
            self.assertEqual(kept, [])
            self.assertEqual(actual, prefix + "".join(f"{key}={line}\n" for line in expected))

    def test_literals(self):
        body = rf'''# preflight
{self.tool} -c 'a "file"\x' "" 'x$HOME %i' ";" "it's #1" # comment
true; :; exec tool end;'''
        for header in (PLAIN, STRICT):
            self.check(body, [
                rf'''{self.tool} -c "a \"file\"\\x" "" "x$$HOME %%i" ";" "it's #1"''',
                f"@{self.tool} tool end",
            ], header=header)

    def test_phases_and_prefixes(self):
        for key in PHASES:
            with self.subTest(key=key):
                self.check(f"{self.tool} a; {self.tool} b", [f"+{self.tool} a", f"+{self.tool} b"],
                           key=key, flags="+", settings="Type=oneshot\n")
        for flags in ("-", "!", "!!", "-+:"):
            self.check(str(self.tool), [flags + str(self.tool)], flags=flags)
        self.check(f"{self.tool} arg", [f"@{self.tool} {self.tool} arg"], flags="@", tail=" wrapper")
        self.check(f"{self.tool} '$a%u'", [f':{self.tool} "$a%%u"'], flags=":")
        self.check("# nothing\ntrue; :", [])
        self.check(":", ["/store/true"], key="ExecStart", settings="Type=oneshot\n")
        self.check(":", [], key="ExecStart",
                   settings="Type=oneshot\nRemainAfterExit=yes\nExecStop=/stop\n")
        self.check("tool", [f"@{self.tool} tool"], key="ExecStart")

    def test_shell_constructs(self):
        for body, reason in [
            ("tool 'broken", "unterminated quote"), ('tool "a"b', "joined words"),
            ("tool $x", "parameter expansion"), ("tool `id`", "command substitution"),
            ("tool *", "glob"), ("tool {a,b}", "brace expansion"), ("tool ~", "tilde expansion"),
            ("tool >out", "redirection"), ("tool <<EOF", "redirection"),
            ("tool | tool", "pipeline or control operator"), ("tool && tool", "pipeline or control operator"),
            ("tool || tool", "pipeline or control operator"), ("tool &", "pipeline or control operator"),
            ("(tool)", "subshell or function"), ("fun() { tool; }", "subshell or function"),
            ("if tool; then tool; fi", "keyword if"), ("exec tool; true", "non-final exec"),
            ("exec -a x tool", "unsupported exec"), ("VAR=x tool", "assignment"),
            ("cd /", "builtin or keyword cd"), ("echo hello", "builtin or keyword echo"),
            ("tool \\", "backslash"),
        ]:
            with self.subTest(body=body):
                self.check(body, reason=reason + " at line 4")
        for char in "$`\\!":
            self.check(f'tool "{char}x"', reason="expansion or escape in double quotes at line 4")

    def test_lookup(self):
        for setting in ("EnvironmentFile=-/run/env", "PassEnvironment=USER PATH"):
            self.check("tool", settings=setting + "\n",
                       reason=setting.split("=")[0] + "= may change PATH")
        self.check("tool", settings=f"Environment=PATH=/bin:{self.bin}\n",
                   reason="non-store PATH entry before match")
        self.check("tool", [f"@{self.tool} tool"],
                   settings=f"PassEnvironment=USER\nEnvironment=PATH={self.bin}:/bin\n")
        self.check("tool", settings="Environment=\n", reason="no unit PATH")
        self.check("tool", settings="Environment=BASH_ENV=/run/prelude\n",
                   reason="custom shell environment")
        self.check("missing", reason="command missing from PATH")
        (self.bin / "outside").symlink_to("/run/tool")
        self.check("outside", reason="link outside closure")
        for path in ("/bin/sh", "./tool", self.bin / "absent", self.bin / "../bin/tool"):
            self.check(str(path), reason="executable outside closure or missing")

    def test_service_semantics(self):
        self.check("tool", header="#!/bin/bash\nset -e\n\n", reason="unrecognized makeJobScript header")
        self.check("tool", header=f"#!{SHELL}\nset -e\n", reason="unrecognized makeJobScript header")
        self.check("tool", tail=" extra", reason="wrapper arguments")
        self.check("tool", settings="Type=notify\n", key="ExecStart",
                   reason="service type depends on the shell PID")
        self.check("tool; tool", key="ExecStart", reason="Type=oneshot required without exactly one start")
        self.check("tool; tool", flags="-", reason="failure could continue a set -e script")
        self.check("tool; tool", settings="SuccessExitStatus=1\n",
                   reason="failure could continue a set -e script")
        self.check("tool", key="ExecStart", settings="KillMode=process\n",
                   reason="KillMode depends on the shell PID")
        self.check("exec tool", [f"@{self.tool} tool"], key="ExecStart", settings="KillMode=process\n")


if __name__ == "__main__":
    unittest.main()
