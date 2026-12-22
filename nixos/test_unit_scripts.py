"""Exercise the installed Exec syntax and the decision to keep a wrapper."""

import itertools
import json
import locale
import os
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import re
from functools import cache
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from snippets import parse_bash
import script_cases
import service_options
import service_tests
import service_words
from activation_script import compile_script
from script_cases import Grammar, shrink
from unit_scripts import Closure, Keep, PHASES, compile_units, convert, encode, rewrite


SHELL = "/nix/store/bash/bin/bash"
PLAIN = f"#!{SHELL}\nset -e\n\n"
STDIN = b"input one\ninput two\n"
STRICT = f'#!{SHELL}\nset -o errexit\nset -o nounset\nset -o pipefail\n\nexport PATH="$PATH"\n\n'


# The wrapper of nixpkgs, with a tool in place of the final link.
ACTIVATION = """#!@shell@

export PATH="$PATH"

source @library@

systemConfig='@out@'

export PATH=/empty
for i in @missing@ @package@; do
    PATH=$PATH:$i/bin:$i/sbin
done

_status=0
trap "_status=1 _localstatus=\\$?" ERR

# Ensure a consistent umask.
umask 0022

@snippets@
tool link "$(tool "$systemConfig")" >current

exit $_status
"""
SNIPPET = """#### Activation script snippet @name@:
_localstatus=0
@body@

if (( _localstatus > 0 )); then
  printf "Activation script snippet '%s' failed (%s)\\n" "@name@" "$_localstatus"
fi

"""


def activation(shell, package, bodies):
    """A script with some snippets, as the build of a system installs it."""
    library = package / "lib.sh"
    library.write_text('warn() {\n    printf "\\033[1;35mwarning:\\033[0m %s\\n" "$*" >&2\n}\n')
    (package / "sbin").mkdir(exist_ok=True)
    snippets = "".join(SNIPPET.replace("@name@", f"part{index}").replace("@body@", body)
                       for index, body in enumerate(bodies))
    text = ACTIVATION
    for name, value in (("shell", shell), ("library", library), ("missing", package / "other"), ("package", package),
                        ("snippets", snippets)):
        text = text.replace(f"@{name}@", str(value))
    return text


def run_commands(lines, env):
    """Model the subset of systemd syntax emitted by quote() and lower()."""
    log = b""
    for line in lines:
        words = []
        while line:
            if line.startswith('"'):
                word, end = json.JSONDecoder().raw_decode(line)
                line = line[end:].lstrip()
            else:
                word, _, line = line.partition(" ")
            words.append(word.replace("%%", "%"))
        flags, path = words[0].split("/", 1)
        path = "/" + path
        argv = words[1:] if "@" in flags else [path, *words[1:]]
        if ":" not in flags:
            argv = [arg.replace("$$", "$") for arg in argv]
        result = subprocess.run(argv, executable=path, env=env, capture_output=True)
        log += result.stdout
        if result.returncode and "-" not in flags:
            return log, result.returncode
    return log, 0


@cache
def runner():
    if path := os.environ.get("SERVICE_SCRIPT_RUNNER"):
        return Path(path)
    root = Path(__file__).resolve().parents[1]
    result = subprocess.run(["cargo", "build", "--locked", "-p", "service-script",
                             "--example", "run-service", "--message-format=json"],
                            cwd=root, stdout=subprocess.PIPE, check=True)
    return next(Path(msg["executable"]) for line in result.stdout.splitlines()
                if (msg := json.loads(line)).get("executable"))


def run_program(data, env, errors=None, cwd=None, stdin=None):
    with TemporaryDirectory() as directory:
        path = Path(directory) / "program.json"
        path.write_text(data)
        result = subprocess.run([runner(), path], env=env, cwd=cwd, capture_output=True, input=stdin)
    if errors is not None:
        errors.extend(result.stderr)
    return result.stdout, result.returncode


class UnitScripts(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name).resolve()
        self.bin = self.store / "pkg/bin"
        self.bin.mkdir(parents=True)
        self.tool = self.bin / "tool"
        self.tool.write_bytes(b"#!/bin/sh\n")
        self.tool.chmod(0o755)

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
        self.check('tool "a"b', [f"@{self.tool} tool ab"])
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

    def test_module_scripts(self):
        # A module may write a script to a package of its own, with
        # errexit in the first line.
        for name, header, body, commands in (
                ("firewall-start", f"#! {SHELL} -e\n", "tool a; tool b", ["tool a", "tool b"]),
                ("start", f"#! {SHELL} -e\n", "tool a", ["tool a"]),
                ("other", f"#! {SHELL}\n", "tool a", None),
                ("strict", f"#! {SHELL} -eu\n", "tool a", None)):
            package = self.store / f"hash-{name}"
            script = package / "bin" / name
            script.parent.mkdir(parents=True)
            script.write_text(header + body + "\n")
            script.chmod(0o755)
            closure = Closure([package, self.bin.parent])
            prefix = f'[Service]\nType=oneshot\nEnvironment="PATH={self.bin}"\n'
            for key in ("ExecStart", "ExecReload", "ExecStop"):
                with self.subTest(name=name, key=key):
                    unit = f"{prefix}{key}=@{script} {name}\n"
                    actual, kept = rewrite(unit, SHELL, closure, "/store/true")
                    self.assertEqual(kept, [])
                    self.assertEqual(actual, unit if commands is None else prefix + "".join(
                        f"{key}=@{self.tool} {line}\n" for line in commands))
            self.assertEqual(rewrite(unit, SHELL, Closure([self.bin.parent]), "/store/true"), (unit, []))

    def test_shell_constructs(self):
        for body, reason in [
            ("tool 'broken", "unterminated quote"),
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

    def test_executable_format(self):
        self.tool.write_text("exit 7\n")
        self.check("tool", reason="executable needs the shell")
        self.check(str(self.tool), reason="executable needs the shell")
        self.tool.write_bytes(b"\x7fELF")
        self.check("tool", [f"@{self.tool} tool"])

    def test_shell_environment(self):
        for name in ("OPTERR", "OPTIND", "COMP_WORDBREAKS", "PS1", "PS2", "LINES", "COLUMNS"):
            with self.subTest(variable=name):
                self.check(f"tool ${name}", settings=f"Environment={name}=9\n",
                           reason="parameter expansion at line 4")
        for name in ("BASH_ENV", "ENV", "BASHOPTS", "SHELLOPTS", "BASH_COMPAT", "POSIXLY_CORRECT",
                     "POSIX_PEDANTIC", "EXECIGNORE", "GLOBIGNORE", "BASH_FUNC_tool", "CDPATH"):
            for setting in (f'Environment="OTHER=value" "{name}=x"', f"PassEnvironment=USER {name}"):
                with self.subTest(setting=setting):
                    self.check(str(self.tool), settings=setting + "\n", reason="custom shell environment")
        self.check("tool", [f"@{self.tool} tool"], settings="Environment=LABEL=EXECIGNORE\n")

    def test_unknown_parser_fields(self):
        body = "tool >out"
        parsed = parse_bash(PLAIN + body + "\n")
        tree = json.loads(parsed.stdout)
        stmt = tree["Stmts"][-1]
        stmt["Redirects"] = stmt.pop("Redirs")
        parsed.stdout = json.dumps(tree)
        with patch("job_script.parse_bash", return_value=parsed):
            self.check(body, reason="unknown shfmt Stmt field Redirects at line 4")

        body = 'if test -n hello; then tool "abc"; fi'
        parsed = parse_bash(PLAIN + body + "\n")
        tree = json.loads(parsed.stdout)
        call = tree["Stmts"][-1]["Cmd"]["Then"][0]["Cmd"]
        call["Args"][1]["Parts"][0]["Parts"][0]["Expansion"] = True
        parsed.stdout = json.dumps(tree)
        with patch("job_script.parse_bash", return_value=parsed):
            self.check(body, reason="unknown shfmt Lit field Expansion at line 4")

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

    def test_headers_and_options(self):
        self.check("tool", [f"@{self.tool} tool"],
                   header=f"#!{SHELL}\n# generated\nset  -e; ")
        self.check("tool", [f"@{self.tool} tool"],
                   header=f'#!{SHELL}\nset -o errexit; set -o nounset; set -o pipefail; '
                          'export PATH="${PATH}"; ')
        for header in (PLAIN, STRICT):
            self.check("x='*'; set -f; tool $x", [f'@{self.tool} tool "*"'], header=header,
                       settings="UnsetEnvironment=x\n")
            self.check("x='*'; tool $x", reason="glob at line " + str(header.count("\n") + 1),
                       header=header)
        self.check("tool", header=STRICT.replace('$PATH', '${PATH:-/tmp}'),
                   reason="unrecognized makeJobScript header")

    def test_constants(self):
        self.check('tool "$OPTIONS" $OPTIONS "$CACHE_DIRECTORY"',
                   [f'@{self.tool} tool "a b" a b /custom'],
                   settings='Environment=OPTIONS=old\nEnvironment="OPTIONS=a b" '
                            'CACHE_DIRECTORY=/custom\nCacheDirectory=app\n')
        self.check('tool "$RUNTIME_DIRECTORY" "$STATE_DIRECTORY" "$CACHE_DIRECTORY" '
                   '"$LOGS_DIRECTORY" "$CONFIGURATION_DIRECTORY"',
                   [f'@{self.tool} tool /run/app /var/lib/name/data /var/cache/cache '
                    '/var/log/logs /etc/conf'],
                   settings='RuntimeDirectory=app\nStateDirectory=name/data\nCacheDirectory=cache\n'
                            'LogsDirectory=logs\nConfigurationDirectory=conf\n')
        self.check('tool "$RUNTIME_DIRECTORY"', [f'@{self.tool} tool /run/a:/run/a/b:/run/z'],
                   settings='RuntimeDirectory=z a/b\nRuntimeDirectory=a z\n')
        for setting in ("EnvironmentFile=/run/env", "PassEnvironment=OPTIONS",
                        "UnsetEnvironment=OPTIONS", "PAMName=login"):
            self.check('tool "$OPTIONS"', settings=f'Environment=OPTIONS=abc\n{setting}\n',
                       reason=setting.split("=")[0] + "= may change OPTIONS at line 4")
        self.check('tool "$STATE_DIRECTORY"', settings="StateDirectory=%i\n",
                   reason="dynamic StateDirectory= at line 4")
        self.check('tool "$STATE_DIRECTORY"', settings="StateDirectory=a:b\n",
                   reason="unsupported StateDirectory= at line 4")
        self.check("args='one two'; exec tool $args", reason="assignment may export args at line 4")
        self.check("args='one two'; exec tool $args", [f"@{self.tool} tool one two"],
                   settings="UnsetEnvironment=args\n")
        self.check("args='one two'; exec tool $args", settings="UnsetEnvironment=args=old\n",
                   reason="UnsetEnvironment= may change args at line 4")
        self.check("OPTIONS=other; tool", settings="Environment=OPTIONS=abc\n",
                   reason="assignment to environment or shell variable OPTIONS at line 4")

    def test_keep_dynamic_code(self):
        for script, reason in [
            ('tool "$@"', "expansion or escape in double quotes"),
            ("tool ${x:-foo}", "parameter expansion"),
            ("tool $RANDOM", "parameter expansion"),
            ("tool ${!name}", "parameter expansion"),
            ("tool $((1+2))", "unsupported expansion ArithmExp"),
            ("tool $(id)", "command substitution"),
            ("tool $(dirname $x)", "command substitution"),
            ("tool $(basename --help)", "command substitution"),
            ("tool $(dirname file; tool)", "command substitution"),
            ("if [ -e /run/file ]; then tool; fi", "runtime or unsupported test"),
            ("if [[ -d /run ]]; then tool; fi", "runtime or unsupported test"),
            ("tool || true >out", "redirection"),
            ("exec tool || :", "unsupported exec"),
            ("INVOCATION_ID=x; tool", "assignment to environment or shell variable INVOCATION_ID"),
            ("IFS=,; tool", "assignment to environment or shell variable IFS"),
            ("a=(1); tool", "array assignment"),
            ("x+=foo; tool", "complex assignment"),
            ("x=$(false); tool", "command substitution"),
        ]:
            with self.subTest(script=script):
                self.check(script, reason=reason + " at line 4")
        self.check("tool || true; tool", reason="failure could continue a set -e script",
                   settings="SuccessExitStatus=23\n")
        self.check("tool || true; tool", reason="Type=oneshot required without exactly one start",
                   key="ExecStart")
        self.check("tool || true", [f"-+@{self.tool} tool"], flags="+")
        self.check("tool || :", [f"-@{self.tool} tool"], flags="-")

    def test_program_files(self):
        package = self.store / "hash-unit-script-one-start"
        wrapper = package / "bin/one-start"
        wrapper.parent.mkdir(parents=True)
        wrapper.write_text(PLAIN + 'if [ ! -e /run/file ]; then tool; fi\n')
        wrapper.chmod(0o755)
        closure = Closure([package, self.bin.parent])
        programs = self.store / ".epitaph-programs/one.service"
        unit = f"[Service]\nType=oneshot\nEnvironment=PATH={self.bin}\nExecStart={wrapper}\n"
        text, kept = rewrite(unit, SHELL, closure, "/true", programs=programs)
        self.assertEqual(kept, [])
        path = programs / "3.json"
        self.assertEqual(text, unit + "X-Epitaph-Program=.epitaph-programs/one.service/3.json\n")
        self.assertEqual(json.loads(path.read_text()), [
            1, text, 4, {}, [["if", "-e", "/run/file", [], [["run", str(self.tool), ["tool"]]]]]])
        self.tool.write_text("exit 7\n")
        self.assertEqual(rewrite(unit, SHELL, closure, "/true", programs=programs),
                         (unit, [("start", "executable needs the shell")]))
        self.tool.write_bytes(b"#!/bin/sh\n")
        filtered = unit + "SystemCallFilter=~fork\n"
        actual, kept = rewrite(filtered, SHELL, closure, "/true", programs=programs)
        self.assertEqual(kept, [])
        self.assertEqual(actual, text + "SystemCallFilter=~fork\n")
        self.assertEqual(json.loads(path.read_text()), [
            1, actual, 4, {}, [["if", "-e", "/run/file", [], [["run", str(self.tool), ["tool"]]]]]])
        for setting in ("AmbientCapabilities=CAP_DAC_OVERRIDE", "SecureBits=noroot",
                        "CapabilityBoundingSet=CAP_KILL", "RootDirectory=/other"):
            original = unit + setting + "\n"
            actual, kept = rewrite(original, SHELL, closure, "/true", programs=programs)
            self.assertEqual(actual, text + setting + "\n")
            self.assertEqual(kept, [])

    def test_unchanged_unit(self):
        # A switch compares the text of the units in two generations.
        package = self.store / "hash-unit-script-one-start"
        wrapper = package / "bin/one-start"
        wrapper.parent.mkdir(parents=True)
        wrapper.write_text(PLAIN + "if [ ! -e /run/file ]; then tool; fi\n")
        wrapper.chmod(0o755)
        unit = f"[Service]\nType=oneshot\nEnvironment=PATH={self.bin}\nExecStart={wrapper}\n"
        source = self.store / "source.service"
        source.write_text(unit)
        texts = []
        for generation, other in ("first", "one"), ("second", "two"):
            root = self.store / generation
            root.mkdir()
            (root / "one.service").symlink_to(source)
            (root / "other.service").write_text(f"[Service]\nExecStart=/bin/{other}\n")
            compile_units(root, SHELL, Closure([package, self.bin.parent, source, root]), "/true", sys.stderr)
            texts.append((root / "one.service").read_text())
            name = texts[-1].split("X-Epitaph-Program=")[1].strip()
            self.assertEqual(json.loads((root / name).read_text())[1], texts[-1])
        self.assertEqual(*texts)

    def test_runtime_environment(self):
        script = PLAIN + 'echo "$VALUE"\n'
        for settings in ({"PAMName": ["login"]}, {"EnvironmentFile": ["/run/env"]},
                         {"PassEnvironment": ["VALUE"]}, {"Environment": ["VALUE=%i"]}):
            program = convert(script, SHELL, Closure([]), settings, "ExecStart", "", runtime=True)
            for env in ({}, {"VALUE": "two words"}):
                result = subprocess.run([shutil.which("bash")], input=script.encode(),
                                        env=env, capture_output=True)
                self.assertEqual(run_program(encode("", 1, program), env),
                                 (result.stdout, result.returncode))

    def test_manager_variables(self):
        # The manager supplies these for reasons a build cannot see. Bash
        # makes up HOME, which only an actual value can replace.
        settings = {"Environment": [f"PATH={self.bin}"]}
        program = convert(PLAIN + 'tool "$HOME"\n', SHELL, Closure([self.bin]), {**settings, "PAMName": ["login"]},
                          "ExecStart", "", runtime=True)
        self.assertIn("HOME", program[2])
        directory = str(self.store / "a directory")
        for body, required in [
            ('tool "$CREDENTIALS_DIRECTORY"; export x="$INVOCATION_ID"; tool "$x"; tool $USER', None),
            ('set -u; echo "$CREDENTIALS_DIRECTORY"; echo no', None),
            ('tool "$HOME"', {"HOME": None}),
        ]:
            script = PLAIN + body + "\n"
            program = convert(script, SHELL, Closure([self.bin]), settings, "ExecStart", "", runtime=True)
            self.assertEqual(program[2] if len(program) == 3 else None, required)
            for extra in ({}, {"CREDENTIALS_DIRECTORY": directory, "INVOCATION_ID": "1", "USER": "a b"}):
                env = {"PATH": str(self.bin), "HOME": directory, **extra}
                bash = subprocess.run([shutil.which("bash")], input=script.encode(), env=env, capture_output=True)
                self.assertEqual(run_program(encode("", 1, program), env), (bash.stdout, bash.returncode))

    def test_conditional_lookup(self):
        settings = {"EnvironmentFile": ["/run/env"], "Environment": [f"PATH={self.bin}"]}
        program = convert(STRICT + 'tool "$VALUE"\n', SHELL, Closure([self.bin]),
                          settings, "ExecStart", "", runtime=True)
        self.assertEqual(program[2], {"PATH": str(self.bin), "VALUE": None})

    def test_redirects(self):
        closure = Closure([self.bin])
        self.tool.write_text(f"""#!{shutil.which('bash')}
case "$1" in
    both) echo out; echo err >&2 ;;
    fd) {shutil.which('cat')} <&3 >&4 ;;
    *) {shutil.which('cat')} ;;
esac
""")
        env = {"PATH": str(self.bin), "file": str(self.store / "a file")}
        settings = {"Environment": [f'PATH={self.bin} "file={env["file"]}"']}
        for body in [
            'echo text > "$file"; tool < "$file"',
            'echo one > "$file"; echo two >> "$file"; tool < "$file"',
            'tool both 2>"$file"; tool both 2>>"$file"; tool < "$file"',
            'tool both &>"$file"; tool < "$file"',
            'tool both 2>&1 >"$file"; tool < "$file"',
            'tool both >"$file" 2>&1; tool < "$file"',
            'echo abc >"$file"; tool fd 3<"$file" 4>&1',
            'echo abc >"$file"; tool fd 4>>"$file" 3<<<word; tool <"$file"',
            'echo abc >"$file"; : >"$file"; tool <"$file"',
            'echo abc >"$file"; true >"$file"; tool <"$file"',
            'tool both <"$file"; echo bad', 'echo bad >"$file/missing"',
            'exec tool both <"$file"', 'echo bad >"$file/missing" || :; echo ok',
            'echo bad 1</dev/null', 'echo bad 1</dev/null || true; echo ok',
            'echo self 7>&7', 'echo bad 7>&8', 'echo hello >&2', 'tool both 2>&1', 'tool both 4>&2 2>&1 1>&4',
            'echo -e hi',
            'echo; echo -n a b; echo -E -nn c; echo -nx; echo -- -n',
            r"echo 'a\nb' '' x", 'echo hello; echo "two words" >"$file"; tool <"$file"',
            'x="a  b"; tool <<<$x', 'tool <<<""', 'tool <<EOF\nEOF',
            'x=word; tool <<EOF\n"$x" ${x} \\$x \\` \\\\ \\" \\q\njoined\\\nline\nEOF',
            'x=word; tool <<-EOF\n\t\t$x\n \t$x\n\tfoo\\\n\tbar\n\tEOF',
            'tool <<-\'EOF\'\n\t$x\\\n\tline\n\tEOF',
            "tool <<-EOF\nabc" + "\\" * 3 + "\n\tbar\nEOF",
            *[f"tool <<{delimiter}\n$x \\\\ \" ' \\` \\$x\\\nline\nEOF"
              for delimiter in ("'EOF'", '"EOF"', r"\EOF", "E'O'F", "$'EOF'", 'E"O"F', r"E\OF")],
        ]:
            with self.subTest(body=body):
                script = PLAIN + body + "\n"
                path = Path(env["file"])
                path.unlink(missing_ok=True)
                bash = subprocess.run([shutil.which("bash")], input=script.encode(), env=env,
                                      capture_output=True)
                content = path.read_bytes() if path.exists() else None
                path.unlink(missing_ok=True)
                program = convert(script, SHELL, closure, settings, "ExecStartPre", "", runtime=True)
                errors = bytearray()
                self.assertEqual(run_program(encode("", 1, program), env, errors),
                                 (bash.stdout, bash.returncode), bash.stderr.decode())
                if ">&2" in body or "both" in body and bash.returncode == 0:
                    self.assertEqual(errors, bash.stderr)
                self.assertEqual(path.read_bytes() if path.exists() else None, content)

        for body in ["tool <<EOF", "exec >$unknown", "tool >$unknown",
                     "tool <<EOF\n$unknown\nEOF", "tool <<<$(bad)",
                     "exec 255>out", "tool 3>&2-", "tool {A}>out", "exec {PATH}>out; tool",
                     "{ exec {A}>out; } >out", "A=10; { exec {A}>&-; } >out", "{ exec 200>out; } >out", "exec 3>&255",
                     "exec 2>&-", "exec <&-", "x=$(echo 1); exec >&$x", "f() { :; }; f >&-", "exec 3<&word", "exec {A}>&$file",
                     "tool >/dev/tcp/example/1", "x=$(echo 1); tool </dev/tcp/example/$x", "tool >/dev/udp/$file",
                     "for i in 1 2; do (: </dev/tcp/::1/$i) || :; done", "x=$(echo a); exec 3<>/dev/tcp/$x/1",
                     "x=/dev/tcp/$(echo a)/1; tool >$x", "x=$(echo /dev/udp/a/1); tool >&$x", "x=$(echo 1); tool </dev/fd/$x",
                     "x=/dev/tcp/$(echo a)/1; y=$(<$x)"]:
            with self.subTest(body=body), self.assertRaises(Keep):
                convert(PLAIN + body + "\n", SHELL, closure, settings, "ExecStartPre", "", runtime=True)

    def comparison(self, language="C", *, generated=False, expanded=False):
        """Return a function that runs a body in both interpreters."""
        shell = shutil.which("bash")
        self.tool.write_text(f"""#!{shutil.which("bash")}
case "$1" in
  fail) echo diagnostic >&2; exit 7 ;;
  bytes) printf 'a\\0b\\n\\n' ;;
  invalid) printf '\\377x' ;;
  pwd) echo "$PWD" ;;
  big) printf '%100000s' z ;;
  long) printf '%2000000s' z ;;
  level) echo "$SHLVL" ;;
  copy) {shutil.which("cat")} ;;
  env) echo "$x" ;;
  cat) shift; {shutil.which("cat")} "$@" ;;
  ignored) {sys.executable} -c 'import signal; print(signal.getsignal(2), signal.getsignal(3))' ;;
  fds) for fd in 0 1 2 3 4 5 6 9 10 11 12 13 200; do {{ : >&$fd; }} 2>/dev/null && echo "fd $fd"; done ;;
  *) printf '<%s>\\n' "$@" ;;
esac
""")
        env = {"PATH": str(self.bin), "LC_ALL": language, "x": "inherited", "HOME": "/home/a user"}
        settings = {"Environment": [f"PATH={self.bin} LC_ALL={language} x=inherited"]}
        if generated:
            for name in ("dirname", "basename"):
                helper = self.bin / name
                helper.write_text(f'#!{shell}\nexec {shutil.which(name)} "$@"\n')
                helper.chmod(0o755)
        closure = Closure([self.bin], self.bin if generated else None)

        def execute(script, program=None):
            with TemporaryDirectory() as temp:
                cwd = Path(temp).resolve()
                (cwd / "dir").mkdir()
                (cwd / "alias").symlink_to("dir")
                for name in ["a", "b b", ".hidden", "Z"]:
                    (cwd / name).touch()
                if program is None:
                    # A script on standard input would share it with the
                    # commands that read or duplicate that descriptor.
                    with TemporaryDirectory() as other:
                        path = Path(other) / "script"
                        path.write_text(script)
                        result = subprocess.run([shell, path], input=STDIN, cwd=cwd, env=env,
                                                capture_output=True)
                    out, errors, status = result.stdout, result.stderr, result.returncode
                else:
                    errors = bytearray()
                    out, status = run_program(program, env, errors, cwd, STDIN)
                markers = (b"Argument list too long", b"ignored null byte", b"integer expected", b"missing/file:", b"division by 0",
                           b"numeric argument required")
                if expanded or generated:
                    markers += (b"unbound variable", b"ambiguous redirect", b"binary operator expected",
                                b"too many arguments", b"unary operator expected", b"invalid number",
                                b"x: required")

                def diagnostic(line):
                    if b"ignored null byte" in line:
                        return b"ignored null byte\n"
                    if line.startswith(b"+"):
                        # A trace is exact, except for the shell's PID and
                        # for diagnostics which the script has read back.
                        if generated:
                            line = re.sub(rb"(?:redirection|" + re.escape(os.fsencode(shell)) + rb": line \d+): .*",
                                          b"<shell error>", line)
                        return re.sub(rb"(\+ test )\d+( -gt 0)", rb"\1<pid>\2", line)
                    if expanded and b"division by 0" not in line and (b"arithmetic syntax error" in line or line.startswith(b"arithmetic expression:")):
                        return b"arithmetic syntax error\n"
                    if generated:
                        # Retain both the parameter's name and any custom
                        # error message. Bash prefixes them with a location.
                        if not any(text in line for text in (b"unbound variable", b"ambiguous", b"error token")):
                            param = re.fullmatch(rb"[^:\n]+: line \d+: ((?:x|nope): .*)\n", line)
                            if param:
                                return param[1] + b"\n"
                        # Two descriptors can write over parts of a line.
                        if re.search(rb": Bad file descriptor\n$", line):
                            return b"<shell error>\n"
                        if b": printf: " in line and b": line " in line:
                            return b"printf: " + line.split(b": printf: ", 1)[1]
                        # Shell-generated diagnostics include a location and
                        # platform-specific phrasing. Tool stderr stays exact.
                        if line.startswith(os.fsencode(shell) + b":") or line.startswith(b"bash:") or line.startswith(
                                (b"run ", b"test:", b"echo:", b"read:", b"exit:", b"return:", b"cd:", b"redirection:", b"ambiguous redirect", b"arithmetic expression:")) or b"unbound variable" in line:
                            return b"<shell error>\n"
                    for marker in markers:
                        if marker in line:
                            return marker + b"\n"
                    return line
                def clean(text):
                    """Compare Bash's own diagnostics by cause, wherever a
                    redirect sent them, ignoring shell name, line number and
                    the platform's errno formatting."""
                    if program is None:
                        text = text.replace(os.fsencode(path) + b":", os.fsencode(shell) + b":")
                        text = text.replace(os.fsencode(path), b"bash")
                        # In captured output an error can follow other text.
                        text = re.sub(rb"(?<=[^\n\0])" + re.escape(os.fsencode(shell)) + rb": line \d+: (?=[^:\n]+: [^:\n]+$)",
                                      b"redirection: ", bytes(text), flags=re.M)
                    text = re.sub(rb"(?m) \(os error \d+\)$", b"", bytes(text))
                    # Bash pretty-prints a multi-line substitution in the
                    # diagnostic for an ambiguous redirect.
                    if (expanded or generated) and b"ambiguous redirect" in text:
                        text = re.sub(rb"(?ms)^([^:\n]+: line \d+: )[^\n]*\$\("
                                      rb"(?:(?!^[^:\n]+: line \d+: ).)*?\)[^\n]*: ambiguous redirect$",
                                      rb"\1ambiguous redirect", bytes(text))
                    # Bash also embeds the operand twice in arithmetic errors.
                    if (expanded or generated) and b"error token is" in text:
                        text = re.sub(rb'(?ms)^([^:\n]+: line \d+: )(?:(?!^[^:\n]+: line \d+: ).)*?'
                                      rb': (arithmetic syntax error|division by 0)[: ][^\n]*\(error token is ".*?"\)$',
                                      rb"\1\2", bytes(text))
                    # A truncated file which a descriptor still points into
                    # starts with a hole as long as what was written before.
                    lines = ((line, line.lstrip(b"\0")) for line in bytes(text).splitlines(True))
                    return [(b"\0" if line != rest else b"") + diagnostic(rest) for line, rest in lines]

                lines = clean(errors)
                if "|" in script and any(line.startswith(b"+ ") for line in lines):
                    # The members of a pipeline trace concurrently.
                    lines.sort()
                errors = b"".join(lines)
                tree = {p.relative_to(cwd): (p.stat().st_mode, b"".join(clean(p.read_bytes())) if p.is_file() else None)
                        for p in cwd.rglob("*")}
                return status, b"".join(clean(out)).replace(os.fsencode(cwd), b"<cwd>"), errors, tree

        def compare(body):
            if body.startswith("#activation\n"):
                script = activation(shell, self.bin.parent, body.partition("\n")[2].split("\n#snippet\n"))
                data = compile_script(script, shell, Closure([self.bin.parent], self.bin if generated else None), "")
                script, data = (text.replace("@out@", "/nix/store/hash-system") for text in (script, data))
            else:
                header = STRICT if body.startswith("#strict\n") else PLAIN
                script = header.replace(SHELL, shell) + body + "\n"
                program = convert(script, shell, closure, settings, "ExecStartPre", "", runtime=True)
                data = encode("", 1, program)
            ours, bash = execute(script, data), execute(script)
            for _ in range(5):
                if ours == bash or "|" not in body or not re.search("set .*x", body):
                    break
                # Bash writes a trace line in several pieces. The members
                # of a pipeline can write in the middle of each other's.
                ours, bash = execute(script, data), execute(script)
            return ours, bash

        return compare

    def differential(self, bodies, language="C", *, generated=0, expanded=False):
        compare = self.comparison(language, generated=bool(generated), expanded=expanded)
        if not generated:
            for index, body in enumerate(bodies):
                with self.subTest(index=index, body=body):
                    self.assertEqual(*compare(body))
            return

        def mismatch(body):
            try:
                ours, bash = compare(body)
                return ours != bash
            except Keep:
                return False

        compiled, kept = 0, Counter()
        for index, body in enumerate(bodies):
            try:
                ours, bash = compare(body)
            except Keep as error:
                kept[re.sub(r" at line \d+$", "", str(error))] += 1
                continue
            if ours != bash:
                minimal = shrink(body, mismatch)
                self.assertEqual(*compare(minimal), msg=f"case {index}, reduced to {minimal!r} from {body!r}")
            compiled += 1
            if compiled == generated:
                break
        print(f"compiled {compiled}, kept {sum(kept.values())} {dict(kept)}", flush=True)
        self.assertEqual(compiled, generated)

    def test_control_flow(self):
        self.differential([
            'x=$(tool invalid); echo "$x"; tool env; tool "$x"; tool copy <<<"$x"',
            'x=$(false; echo yes; tool copy <<<last); echo "$x"',
            'x=$(echo before; tool fail); echo unreachable',
            '(tool ok); (echo first; tool fail) || echo recovered',
            'cd alias; tool pwd',
            'x=$(echo abc); if [ "$x" -gt 5 ]; then echo no; else echo yes; fi',
            '{ exec tool >missing/file; } || echo recovered; echo after',
            '{ exec tool >log 2>missing/file; } || echo recovered; echo after',
            'if exec tool >missing/file; then echo no; else echo recovered; fi',
            'if exec tool ok >log; then echo unreachable; fi',
            r'x=$(tool copy <<<"-e"); echo "$x" "a\tb"',
            r'x=$(tool copy <<<"-ne"); echo "$x" "a\tb"; echo after',
            *[prefix + r' "a\a\b\e\E\f\n\r\t\v\\\q\0123\x4a\u0061\U00000062" '
              r'"stop\cafter" end; echo next'
              for prefix in ('echo -e', 'x=$(tool copy <<<"-e"); echo "$x"')],
            *[prefix + r' "\0\0777\xff\x\u\U\u03a9\U0001f600"'
              for prefix in ('echo -e', 'x=$(tool copy <<<"-e"); echo "$x"')],
            r'echo -eE "\t"; echo -Ee "\n"; echo -ne -E "\f"; echo -ex "\a"',
            'x=$(tool bytes); echo "$x"; tool env',
            'x=$(tool big); echo -n "$x" >out',
            'echo "a$(tool fail)b"; echo ok',
            'x=$(tool fail); echo unreachable',
            'x=$(tool fail) y=$(echo later); echo "$x$y"',
            'x="$(tool first) $(tool fail)"; echo unreachable',
            'x=$(echo file); echo hi >"$x"; tool copy <"$x"',
            'x=$(echo hello); tool copy <<END\ntext $x\nEND',
            'x=$(echo a); if [[ -f $x ]]; then echo found; fi',
            'x=$(echo a); if [ -e "$x" ]; then x=yes; else x=no; fi; echo "$x"; tool env',
            'if tool fail; then x=a; elif tool ok; then x=b; else x=c; fi; echo "$x"',
            'if [ -f a ]; then y="a b"; else y="a b"; fi; tool $y',
            'if [ -f a ]; then x=1; fi; echo "$x"; x=next; tool env',
            'if ! tool fail; then echo ok; fi; ! true; echo alive',
            'tool fail && echo no; tool fail || echo yes',
            'true && tool fail; echo unreachable',
            'false || false; echo unreachable',
            'false && true', '! tool ok', 'tool fail || exit', 'false || exit 42',
            'if { false; echo yes; }; then echo ok; fi',
            'f() { false; echo yes; }; if f; then echo ok; fi',
            'f() { false; echo yes; }; f; echo unreachable',
            'f() { false && echo yes; }; f; echo unreachable',
            'f() { false; echo yes; }; f && echo ok',
            'f() { false; echo yes; }; ! f; echo ok',
            'f() { tool "$#" "$1" "$2" "$@"; }; f one "two words" ""',
            'f() { x=changed; echo "$1"; }; x=$(echo before); f "$x"; echo "$x"',
            'f() { tool "$@"; }; f; f ""',
            'declare -a a=(one "two words" ""); if (( ${#a[*]} > 0 )); then tool "${a[@]}"; fi',
            'declare -a a=(); if (( ${#a[*]} > 0 )); then unknown; fi; echo ok',
            'x=$(echo "a b"); for i in one "$x" ""; do echo "$i"; done',
            'for i in *; do echo "$i"; done',
            'shopt -s dotglob nullglob; for i in *; do echo "$i"; done',
            'for i in dir/*; do echo "$i"; done',
            'shopt -s nullglob; for i in missing*; do false; done; echo ok',
            'for i in a Z; do x="$x$i"; done; echo "$x"',
            'x=outer; (x=inner; cd dir; umask 077 && echo "$x" >out); echo "$x" >out',
            '(exit 3) || echo recovered; echo ok',
            '(false; echo unreachable); echo unreachable',
            '(false; echo ok) || echo unreachable',
            '{ false && echo no; }; echo yes',
            *[f'x=$(echo 7); if [ "$x" {op} 7 ]; then echo yes; fi; '
              f'if [[ {operand} {op} 7 ]]; then echo yes; fi'
              for op in ("=", "!=", "-eq", "-ne", "-ge", "-gt", "-lt", "-le")
              for operand in (["$x"] if op in ("=", "!=") else ["7", "-3"])],
            'x=$(echo); [ -z "$x" ] && echo empty; [[ -n $x ]] || echo empty',
        ])

    def test_commands_that_do_not_run(self):
        # An argument longer than the kernel accepts.
        long = 'l=$(tool long); '
        self.differential(long + body for body in [
            'tool "$l" || echo "caught $?"; echo next', 'tool "$l"; echo no', 'set +e; tool "$l"; echo "next $?"',
            'if tool "$l"; then echo no; else echo "else $?"; fi', '! tool "$l"; echo next', 'tool "$l" && echo no; echo "next $?"',
            'l=$l tool ok || echo "caught $?"', 'y=$(tool "$l") || echo "caught $?"', '(tool "$l"; echo no) || echo "caught $?"',
            'tool "$l" | tool copy; echo "next $?"', 'set -o pipefail; tool "$l" | tool copy || echo "caught $?"',
            'tool "$l" 2>out || echo "caught $?"', 'exec tool "$l"', 'exec tool "$l" || echo no',
            '(exec tool "$l") || echo "caught $?"', 'trap \'echo "trap $?"\' EXIT; tool "$l"',
            'trap \'echo "trap $?"\' EXIT; exec tool "$l"', 'set +e; trap \'echo "error $?"\' ERR; tool "$l"; echo next',
            'f() { tool "$l"; return 3; }; f || echo "caught $?"', 'while tool "$l"; do echo no; done; echo next',
        ])

    def test_byte_paths(self):
        # Some host filesystems require well-formed Unicode names.
        with TemporaryDirectory() as temp:
            try:
                Path(temp, os.fsdecode(b"\xffx")).touch()
            except OSError as error:
                self.skipTest(f"host filesystem rejected a non-UTF-8 name ({error.strerror})")
        self.differential([
            'x=$(tool invalid); echo data >"$x"; tool copy <"$x"; '
            'if [[ -f $x ]]; then for i in *; do tool "$i"; done; fi',
        ])

    def test_single_match_needs_no_shell(self):
        # The fixture shell does not exist. Under a non-C locale, a
        # wildcard with one or zero matches must still work without it.
        script = PLAIN + 'shopt -s nullglob; for i in * missing*; do echo "$i"; done\n'
        program = convert(script, SHELL, Closure([self.bin]), {}, "ExecStartPre", "", runtime=True)
        self.assertEqual(run_program(encode("", 1, program), {"LANG": "en_US.UTF-8"}, cwd=self.bin),
                         (b"tool\n", 0))

    def test_locale(self):
        saved = locale.setlocale(locale.LC_ALL)
        try:
            locale.setlocale(locale.LC_ALL, "en_US.UTF-8")
        except locale.Error:
            self.skipTest("host lacks en_US.UTF-8")
        finally:
            locale.setlocale(locale.LC_ALL, saved)
        self.differential([
            'shopt -s dotglob nullglob; echo once >>log; for i in *; do echo "$i"; done',
            'for i in a* dir/* missing* ? [aZ]; do echo "$i"; done',
            'shopt -s nullglob; for i in [9] a*; do echo "$i"; done',
            'echo data >é; for i in ?; do echo "$i"; done',
            'echo once >>log; x=éé; printf "%q %s %s" "$x" "${#x}" "${x#?}"',
            r'echo -e "\u03a9\U0001f600"; x=$(tool copy <<<"-e"); echo "$x" "\u03a9"',
        ], "en_US.UTF-8")

    def test_long_values(self):
        """Values which no process can get as an argument."""
        for language in ("C", "en_US.UTF-8"):
            with self.subTest(language=language):
                self.differential(["x=é$(tool long)é; " + body for body in [
                    'y=${x//z/b}; echo "${#x} ${#y}"', 'echo "${x:0:3}|${x: -3}|${x%é}" >out', 'echo "${x#é}|${x^^}" >out',
                    'case $x in é*zé) echo hit ;; *) echo miss ;; esac', '[[ $x == *z? ]] && echo hit; [[ $x == a* ]] || echo miss',
                    '[[ $x =~ z+.$ ]] && echo hit; [[ $x < b ]] || echo miss', 'printf "%s %d" "$x" 7 >out',
                    'printf "%q" "$x" >out', 'export x; echo "${#x} ${x:0:2}"', 'for i in $x; do echo "${#i}"; done',
                    'y=$x$x; y=${y/z/$x}; echo "${#y}"', 'set -x; y=$x; set +x; echo "${#y}"',
                ]], language)

    def test_pipeline_and_loop_signals(self):
        for body in ('{ echo ready >&2; read -r x; } | read -r y',
                     'while true; do echo ready >&2; read -r x; done'):
            program = convert(PLAIN + body + "\n", SHELL, Closure([]), {}, "ExecStart", "", runtime=True)
            path = self.store / "signal.json"
            path.write_text(encode("", 1, program))
            for sig in (signal.SIGINT, signal.SIGTERM):
                with self.subTest(body=body, sig=sig), subprocess.Popen(
                        [runner(), path], stdin=subprocess.PIPE, stderr=subprocess.PIPE,
                        start_new_session=True) as process:
                    try:
                        self.assertEqual(process.stderr.readline(), b"ready\n")
                        os.killpg(process.pid, sig)
                        self.assertEqual(process.wait(timeout=5), -sig)
                    finally:
                        if process.poll() is None:
                            os.killpg(process.pid, signal.SIGKILL)

    def test_traps(self):
        self.differential([
            "x=1; trap 'echo T $x $?' EXIT; x=2; exit 3", "trap 'echo T $?; exit 9' EXIT; exit 4", "trap 'false; exit' EXIT; exit 4",
            "trap '(false; exit); echo $?' EXIT; exit 4", "set -e; trap '(exit 6); echo no' EXIT; exit 4",
            "x=5; trap \"echo $x\" 0; x=6; trap -- 'echo last' exit", "trap 'echo no' EXIT; trap - EXIT; echo end",
            "trap 'echo no' EXIT; trap '' EXIT; trap EXIT; trap 0; echo end",
            "trap 'echo out' EXIT; x=$(trap 'echo in' EXIT; echo a); echo $x; (echo b); (trap 'echo s $?' EXIT; exit 5) || echo $?",
            "c() { local r=$?; echo \"c$r$1$x\"; return 7; }; trap 'c a; echo $?' EXIT; x=3; exit $x",
            "trap 'exec tool $?' EXIT; exit 4", "trap 'echo a\necho b $?' EXIT; false", "trap 'x=1; echo $x $y' EXIT; y=2",
            "y=$(set -eu; trap 'echo a; tool fail; echo b' EXIT; : ${x?}); echo $?$y",
            "(trap 'echo $x $?' EXIT; f() { local x=3; exit 4; }; f) | tool copy", "set -e; (trap 'echo $?' EXIT; unset nope; echo \"$nope\")",
            *("set %s\nx=out; unset nope\nf() { local x=in; %s; }\ntrap 'echo \"T$x$?\" >&2; echo shown' EXIT\n%s\necho next $?"
              % (options, end, place)
              for options in ("-e", "-u") for place in ("f", "{ f; } >out", "(trap 'echo $x' EXIT; f)", "for x in b; do f; done >out")
              for end in ("exit 3", "false", ': "$nope"', "exit 1 2", 'y=$((1/0))', "(exit 4)", "test a = b >out")
              # Bash is not followed in how an expansion error ends a subshell.
              if place[0] != "(" or end in ("exit 3", "false", "(exit 4)", "test a = b >out")),
        ], expanded=True)

    def test_status_between_assignments(self):
        self.differential([
            "s=1 l=$?; echo $l", "false; s=1 l=$?; echo $l", "x=$(tool fail) l=$?; echo $l", "x=$(tool fail) y=1 l=$?; echo $l$?",
        ])

    def test_constants_across_arithmetic(self):
        cases = [
            'd=dir; n=3; ((n > 2)); cd "$d"; echo a >b', 'd=dir; n=3; y=$((n + 1)); cd "$d"; echo "$y" >b',
            'for i in a b; do d=dir; done; cd "$d"; echo "$i" >b', "d=dir; [[ 3 -gt 2 ]]; cd $d; echo a >b",
            # A value can assign to another name.
            'd=dir; read -r n <<<"d=5"; ((n > 2)); echo "$d"', 'd=dir; n="d=5"; for i in 1 2; do ((n > i)); echo "$d"; done',
        ]
        self.differential(cases, generated=len(cases))

    def test_sourced_files(self):
        library = self.bin / "library.sh"
        library.write_text('x=in\nwarn() { echo "warn $1 $x" >&2; }\nfalse\n')
        source = f"source {library}\n"
        cases = [source + "echo $?; warn a; x=out; warn b", f"x=out; . {library}; echo $x", f"set -e; {source}echo no"]
        self.differential(cases, generated=len(cases))
        for body in ("source /missing", f"source {library} a", f"f() {{ . {library}; }}; f", f"if . {library}; then :; fi",
                     f"source {library} >out"):
            with self.subTest(body=body), self.assertRaises(Keep):
                convert(PLAIN + body + "\n", SHELL, Closure([self.bin.parent]),
                        {"Environment": [f"PATH={self.bin}"]}, "ExecStartPre", "", runtime=True)

    def test_error_traps(self):
        header = "s=0; trap 's=1 l=$?; echo \"T$l\"' ERR\n"
        cases = [
            *(start + header + body + "\necho \"$?$s\"" for start in ("", "set +e; ") for body in [
                "false", "tool fail", "false | true", "true | false", "true | (exit 5)", "! true", "false && true", "true && false",
                "false || true", "f() { false; return 4; }; f", "f() { false; :; }; f", "(false; echo in)", "x=$(false; echo a)",
                "x=$(exit 4) y=1", "if false; then :; fi", "if true; then false; fi", "for i in 1 2; do false; done",
                "{ false; echo in; } >out", "{ :; } >missing/a", "tool ok >missing/a", "while false; do :; done",
                "case a in a) false ;; esac", "((0))", "[[ a = b ]]", "[ a = b ]", "read -r i </dev/null",
                "exec tool ok >missing/a", "trap - ERR; false", "trap '' ERR; false", "trap 'echo U' ERR; false",
                "f() { false; }; f || echo no", "cd missing", "x=1 tool fail",
                "f() { return 3; }; f", "f() { [ a = b ] && echo in; }; f", "f() { return 3; }; { f; }", "f() { return 3; }; g() { f; }; g",
            ]),
            "trap 'exit 6' ERR; false; echo no", "trap 'exit' ERR; (exit 5); echo no", "trap 'false; echo a$?' ERR; tool fail; echo b$?",
            "set -e; trap 'echo T$?' ERR; tool fail; echo no", "set -o pipefail; trap 'echo T$?' ERR; false | true; echo $?",
            "caught() { echo c$?; false; return 7; }; trap caught ERR; (exit 3); echo $?",
            "x=a; trap 'x=b' ERR; false; case $x in a) echo a ;; b) echo b ;; esac",
        ]
        self.differential(cases, generated=len(cases))

    def test_unsupported_error_traps(self):
        for body in [
            "f() { trap 'echo T' ERR; false; }; f; false", "x=$(trap 'echo T' ERR; false)", "set -E; trap 'echo T' ERR; false",
            "trap 'echo T' ERR; set -e; false", "trap 'echo T' ERR; trap 'echo E' EXIT", "trap 'echo E' EXIT; trap 'echo T' ERR",
            "[ -f a ] && trap 'echo T' ERR; false", "set -x; trap 'echo T' ERR; false", 'trap "$x" ERR; false',
        ]:
            with self.subTest(body=body), self.assertRaises(Keep):
                convert(PLAIN + body + "\n", SHELL, Closure([self.bin]),
                        {"Environment": [f"PATH={self.bin}"]}, "ExecStartPre", "", runtime=True)

    def test_activation(self):
        cases = ["#activation\n" + "\n#snippet\n".join(bodies) for bodies in [
            ["echo a", "tool a >out"],
            ["false\necho on", "echo b"], ["echo a", "tool fail\ntool ok"], ["false", "false; true", "echo end"],
            ["warn 'a b'", 'if [ -f "$systemConfig/a" ]; then false; fi'],
            ["shared=1", 'echo "$shared$_status$_localstatus"'], ["f() { false; echo in; }", "f\nf || true"],
            ["exit 3", "echo no"], ["umask 077; echo a >out", "tool ok"], ["PATH=$PATH:/other", "tool $PATH"],
            ["trap - ERR", "false"], ["cd dir; tool fail", "echo a >out"], ["for i in a b; do tool $i; done", 'echo "$i"'],
        ]]
        self.differential(cases, generated=len(cases))

    def test_unsupported_activation(self):
        shell = shutil.which("bash")
        closure = Closure([self.bin.parent], self.bin)

        def compile_text(text):
            return compile_script(text, shell, closure, "script")

        plain = activation(shell, self.bin.parent, ["echo a"])
        program = compile_text(plain)
        # Nothing may be at the path which leads the search path.
        self.assertIs(json.loads(program)[5]["/empty"], False)
        self.assertIn("@out@", program)
        # The header replaces the inherited path before anything uses it.
        self.assertNotIn("PATH", json.loads(program)[5])
        used = compile_text(plain.replace("systemConfig=", 'x="$PATH"; systemConfig=', 1))
        self.assertIsNone(json.loads(used)[5]["PATH"])
        for before, after in [
            ("echo a", 'echo "$BASH_VERSION"'), ("echo a", "eval 'echo a'"), ("echo a", "/bin/true"), ("echo a", "missing"),
            ("echo a", "@out@/sw/bin/true"), ("echo a", ": @out@"), ("echo a", "source /other"), ("export PATH=/empty\n", ""),
            (f"#!{shell}", "#!/bin/other"), (f"#!{shell}", f"#!{shell} -e"), ("echo a", "tool " + "a" * 65536),
            ("lib.sh", "none.sh"),
        ]:
            self.assertIn(before, plain)
            with self.subTest(before=before, after=after[:40]), self.assertRaises(Keep):
                compile_text(plain.replace(before, after, 1))

    def test_ending_arguments(self):
        self.differential([
            f"{command}; echo after $?" for args in ('" 7 "', "-1", "300", "abc", '""', "$x", '"$x"', "$n", "-- 3", "$n $n", "abc 1", "--")
            for command in (f"n=4; x=; exit {args}", f"n=4; x=; f() {{ false; return {args}; }}; f", f"n=4; x='1 b'; (exit {args})")
        ], expanded=True)

    def test_definitions(self):
        self.differential([
            *script_cases.DEFINITIONS, *(name.replace("@", '"p q r"') for name in script_cases.NAMES),
            "set -x; for _ in 1 2; do echo a; done", "((PATH=5)); echo \"$PATH\"", "((HOME=5)); echo \"$HOME\"", "exec {PATH}>out; [ -n \"$PATH\" ] && echo set",
        ])

    def test_trap_signals(self):
        """Send a signal to the shell alone or to all its processes once
        the script is ready, and compare how both interpreters end."""
        shell = shutil.which("bash")
        self.tool.write_text(f"#!{shell}\necho ready >&2\n{shutil.which('sleep')} 0.4\necho slept >&2\necho out\n")
        closure = Closure([self.bin])
        settings = {"Environment": [f"PATH={self.bin}"]}
        trap = "trap 'echo trap $? $x >&2' EXIT; x=1; "
        bodies = [
            trap + "tool; echo after", trap + "false || tool; echo after", trap + "x=2 tool; echo after",
            trap + "x=$(tool); echo after $x", trap + "(tool; echo sub); echo after", trap + "tool | true; echo after",
            trap + "tool | { read -r y; echo got >&2; }; echo after",
            trap + "echo ready >&2; read -r x; echo after", trap + "echo ready >&2; readarray y; echo after",
            trap + "echo ready >&2; while :; do :; done", trap + "trap - EXIT; tool; echo after",
            trap + "f() { local x=3; tool; }; f; echo after", trap + "{ tool; echo in; } >&2; echo after",
            trap + "(trap 'echo in $? >&2' EXIT; tool; echo sub); echo after $?", "x=$(" + trap + "tool >&2); echo after $x", "x=$( (" + trap + "tool >&2) ); echo after $x",
            "x=$(true; (" + trap + "tool >&2; :); true); echo after $x",
            "trap 'echo trap $? >&2; tool; echo done' EXIT; exit 3", "(trap 'echo in' EXIT; trap - EXIT; tool); echo after $?",
            "x=$(tool); echo after $?", "tool; echo after $?",
        ]

        def run(argv, sig, group):
            with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env={"PATH": str(self.bin)}, start_new_session=True) as process:
                try:
                    ready = process.stderr.readline()
                    # Let the shell wait for the command which wrote it.
                    time.sleep(0.1)
                    (os.killpg if group else os.kill)(process.pid, sig)
                    out, errors = process.communicate(timeout=10)
                    if group:
                        # Several shells may run a trap at the same time.
                        errors = sorted(errors.splitlines())
                    return process.returncode, out, ready, errors
                finally:
                    if process.poll() is None:
                        os.killpg(process.pid, signal.SIGKILL)

        def compare(case):
            (index, body), sig, group, ignored = case
            script, program = self.store / f"{index}.sh", self.store / f"{index}.json"
            wrapper = [shell, "-c", "trap '' INT; exec \"$@\"", "_"] if ignored else []
            return case, run([*wrapper, runner(), program], sig, group), run([*wrapper, shell, script], sig, group)

        for index, body in enumerate(bodies):
            text = PLAIN + body + "\n"
            (self.store / f"{index}.sh").write_text(text)
            (self.store / f"{index}.json").write_text(encode("", 1, convert(
                text, SHELL, closure, settings, "ExecStartPre", "", runtime=True)))
        signals = (signal.SIGTERM, signal.SIGINT, signal.SIGHUP)
        with ThreadPoolExecutor(8) as executor:
            # Nothing ends an endless loop which ignores the signal.
            ending = [case for case in enumerate(bodies) if "while :" not in case[1]]
            cases = [*itertools.product(enumerate(bodies), signals, (False, True), (False,)),
                     *itertools.product(ending, (signal.SIGINT,), (True,), (True,))]
            for case, ours, bash in executor.map(compare, cases):
                with self.subTest(body=case[0][1], sig=case[1], group=case[2], ignored=case[3]):
                    self.assertEqual(ours, bash)

    def test_pipelines_and_loops(self):
        self.differential([
            'if test -e /; then tool; fi >out',
            'tool | tool',
            'f() { local v; }; f',
            'f() { return; }; f',
            'echo hello | tool copy | tool copy',
            'tool big | tool copy | tool copy >large; echo after',
            'tool fail |& tool copy; echo after',
            'tool fail 2>log |& tool copy',
            'true | tool fail |& tool copy',
            'if { echo before; false; echo after; } | tool copy; then echo ok; fi',
            'echo a | { read -r x; echo "$x"; }',
            'false | true; echo after',
            'true | false; echo unreachable',
            'set -o pipefail; tool fail | false | true; echo unreachable',
            'set -o pipefail; ! tool fail | true; echo ok',
            'set -o pipefail; set +o pipefail; false | true; echo ok',
            'set -o pipefail; if tool fail | true; then echo no; else echo yes; fi',
            'f() { echo first; false; echo last; }; f | tool copy',
            'f() { false; echo last; }; true | f; echo unreachable',
            'f() { echo before; return 3; echo after; }; if f; then false; fi; echo ok',
            'f() { return 6; }; f; echo unreachable',
            'f() { false; return; }; f || echo yes',
            'x=initial; f() { local x=inner; echo "$x"; }; f >log; echo "$x"',
            'x=outer; f() { local x=mid; g; echo "$x"; }; g() { local x=inner; tool env; }; f; tool env',
            'x=one; export x; tool env; unset x; tool env; export x=two; tool env',
            'unset x; declare -x x; x=three; tool env',
            'x=original; x=changed tool env; tool env',
            'x=prefix tool env | tool copy; tool env',
            '{ echo one; echo two; } >log; echo file; tool copy <log',
            '{ echo nope; } >missing/file || echo ok; echo after',
            'if true; then tool fail; fi 2>&1 || echo caught',
            'x=first; until [ "$x" = done ]; do echo "$x"; x=done; done',
            'x=one; while [ "$x" = one ]; do x=two; done; echo "$x"',
            'while false; do false; done; echo ok',
            'while true; do false; break; done; echo unreachable',
            'for a in a b; do for b in c d; do echo "$a$b"; continue 2; done; false; done',
            'while true; do for i in a b; do echo "$i"; break 2; done; false; done; echo after',
            'echo -e "a\\nb" >lines; while read -r x; do echo "$x"; done <lines; echo after',
            'echo -e "a\\nb" | { read x; echo "$x"; tool copy; }',
            'IFS=: read -r a b <<<"x:y:z"; echo "$a" "$b"',
            'IFS= read -r a <<<"  x  "; echo "<$a>"',
            'read a b <<<"  x   y   z  "; echo "<$a>" "<$b>"',
            'read <<<"  x  "; echo "<$REPLY>"',
            r'echo -en "a\0b\0" | while read -r -d "" x; do echo "$x"; done',
            r'echo -n last | { read -r x || echo "$x"; }',
            'if read -r x </dev/null; then false; else echo eof; fi',
        ])

    def test_loops_over_plain_words(self):
        # A function takes an unquoted variable which surely is one word.
        cases = [
            'f() { tool $1 "$#"; }; for i in 22 80:90 a/b; do f $i; f x$i $i; done; echo "$i"',
            'f() { g $1$1; }; g() { tool "$@"; }; for i in a b; do for j in 1 $i; do f $j; done; done',
            'f() { i="c d"; }; for i in a b; do tool $i; f; tool $i; done; tool $i',
            'f() { local i="c d"; tool $i; }; for i in a b; do f $i; tool $i; done',
            'for i in a b; do IFS=a; tool $i x${i}y; done',
            'for i in a b; do i=$(echo "$i *"); tool $i; done',
            'for i in 1 2; do ((i += 1)); tool $i $((i * 2)); done; tool $i',
            'f() { false; tool $1; }; for i in a b; do f $i || tool $?$i; done',
            'false || for i in a b; do tool $? $i; done',
            'for i in a b; do if tool $i; then i=; fi; tool $i; done',
            'for i in a b; do x=$(tool $i); (i="c d"; tool $i); tool $i | tool copy; tool $x; done',
            'f() { tool $1; }; for i in "a b" "*" c; do tool $i; done',
            'for i in a b; do while tool $i; do i="x y"; break; done; tool $i; done',
            'set -u; for i in a b; do tool $i; unset i; tool ${i-c d}; done',
            'set -x; for i in a b; do tool $i; done',
        ]
        self.differential(cases, generated=len(cases))
        _, steps = convert(PLAIN + "f() { tool $1; }; for i in a b; do f $i; done\n", SHELL, Closure([self.bin.parent]),
                           {"Environment": [f"PATH={self.bin}"]}, "ExecStartPre", "", runtime=True)
        self.assertEqual(steps[-1], [
            "for", "i", ["a", "b"], [["set", "@1", [["i"]], "last"],
                                     ["check", [["group", [["group", [
                                         ["run", str(self.tool), ["tool", [["@1"]]]]]]]]]]]])

    def test_special_parameters(self):
        for body in ('echo "$0" "$$"; ( echo "$$" )', 'unset x; echo "${x:?required}"'):
            script = PLAIN + body + "\n"
            program = convert(script, SHELL, Closure([]), {}, "ExecStart", "", runtime=True)
            path = self.store / "special.json"
            path.write_text(encode("", 1, program))

            def execute(argv):
                process = subprocess.Popen(argv, env={}, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                out, err = process.communicate()
                return process.returncode, out.replace(str(process.pid).encode(), b"<pid>"), b"required" in err

            self.assertEqual(execute([runner(), path]), execute([shutil.which("bash"), "-c", script, "bash"]))

    def test_expansion(self):
        self.differential([
            'printf hi >out',
            'set -e; echo before >out; >out; echo after',
            '>missing/file || echo recovered',
            'x=$(tool); echo $x',
            'x=$(tool); [[ $x == a* ]]',
            'x=$(tool); if [ -e "$x" ]; then y=a; else y=b; fi; tool $y',
            *[f'x=$(echo 7); [[ $x {op} 7 ]]' for op in ("-eq", "-ne", "-ge", "-gt", "-lt", "-le")],
            '[[ abc -eq 0 ]]', '[[ 0x10 -eq 16 ]]', '[[ -010 -eq -8 ]]',
            'x=$(echo "  a b  "); tool pre${x}post ""$x $x""',
            'IFS=:; x=$(echo ":a::c:"); tool $x "$x"; for i in $x; do tool "$i"; done',
            'IFS=" :"; x=$(echo "  : a :  :b:  "); tool $x; tool "a"$x"b"',
            'IFS=; x=$(echo " a b "); tool $x',
            'x=$(echo "a b"); declare -a a=($x "$x" *); tool "${a[@]}" "${#a[*]}"',
            'echo hello >dir/x; tool */x; x=$(echo dir); tool "$x"/*',
            'echo data >"star*"; tool "star*"*; echo a* [ab]*',
            'shopt -s nullglob dotglob; tool missing* *',
            'unset x; echo "${x:-missing}" "${x-default}" "${x:+set}" "${x+set}"',
            'x=; echo "${x:-missing}" "${x-default}" "${x:+set}" "${x+set}"',
            'x=; echo "${x:=value}" "$x"; tool env; echo "${x:?error}"',
            'x=abc; echo "${x:-$(tool fail)}" "${x:+$(echo yes)}"',
            'unset x; y=${x:-$(tool fail)}; echo unreachable',
            'false || y=${x:-$(tool fail)}; echo "$y"',
            'x=abcabc; echo "${#x}" "${x#a*c}" "${x##a*c}" "${x%b*c}" "${x%%b*c}"',
            'x=abcabc; echo "${x/a/Z}" "${x//a/Z}" "${x//b/}"',
            'false || echo "$?"; true; echo "$?"',
            'f() { IFS=:; tool "$*" $*; }; f a b "c d"',
            'echo $((2+3*4)) $((16#ff+010)) $((2**3**2))',
            'x=$(echo 5); ((x += 3)); echo "$x" "$((x++))" "$x"',
            'x=2; ((x *= 4)); [[ x -eq 8 ]]; echo "$x"',
            'x=3; ((0 && (x=1))) || echo "$x"; ((1 || (x=2))); echo "$x"',
            'if ((1 / 0)); then false; else echo recovered; fi; echo alive',
            'if [[ 1/0 -lt 4 ]]; then false; else echo recovered; fi; echo alive',
            '((1 / 0)); echo unreachable',
            'echo "$((1 / 0))"; echo unreachable',
            'n=0; while ((n < 3)); do echo "$n"; ((++n)); done',
            'x=test; case "$x" in no|test*) echo hit;; *) false;; esac',
            'x=hello; if [[ $x == h*o ]]; then echo yes; fi; [[ $x != z* ]]',
            'x=hi; case "$x" in "h*") false;; h?) echo yes;; esac',
            'p=$(echo "h*"); case hi in "$p"*) false;; *) echo ok;; esac',
            'p=$(echo "h*"); [[ h*yes == "$p"* ]] && echo yes',
            'x="a.B-c 1"; echo "${x//[[:alpha:]]/_}" "${x#[[:lower:]]}" "${x%%[![:digit:]]*}" "${x//[[:space:].-]/}" "${x//[.]/}"',
            'x="b c"; case $x in [[:upper:]]*) echo no;; [[=b=]][[.space.]]?) echo yes;; esac; [[ $x == *[[:punct:]]* ]] || echo no',
            'p=$(echo "[[:lower:]]"); echo $p; [[ b == $p ]] && echo yes; [[ b == "$p" ]] || echo no; echo ${p#[[]}',
            *[f'x={value}; p=$(echo "+(a|é)"); [[ $x == $p ]]; echo $?; [[ $x == "$p" ]]; echo $?; case $x in $p) echo yes;; esac'
              for value in ("aaa", "éa", "'+(a|é)'")],
            'tool foo{a,b}{1..3} {c..a} {01..05..2}',
            r'''printf '%s %d %q %%\n' abc 0x10 'two words' def 010 '' ''',
            r'''printf '[%s]\t%d\n' a 2 b 3 c''',
        ])

    def test_unsupported_runtime(self):
        for body in [
            'f() { f; }; f', 'f() { local x=2; g; echo "$x"; }; g() { unset x; }; f',
            'f() { local x=2; g; }; g() { local x=3; h; }; h() { unset x; }; f',
            '((a[1]++))', 'printf "%f" 2', 'echo ~root',
            'echo "${BASH_VERSION%%.*}"', 'echo "${BASH_VERSION:-none}"', 'x=${#BASH_VERSION}', '((BASH_SUBSHELL == 0))',
            'cd ""', 'cd .', 'cd dir/..', 'cd ./dir',
            *[f'for i in {pattern}; do echo "$i"; done'
              for pattern in ("[[:upper:]]", "[[.a.]]", "[[=a=]]")],
            'f() { echo hi; }; ' + ' '.join(f'g{i}() {{ g{i-1}; g{i-1}; }};'
                                           for i in range(1, 16)) + ' g0() { f; }; g15',
        ]:
            with self.subTest(body=body), self.assertRaisesRegex(Keep, "at line"):
                convert(PLAIN + body + "\n", SHELL, Closure([self.bin]),
                        {"Environment": [f"PATH={self.bin}"]}, "ExecStartPre", "", runtime=True)

    def test_expanded_arguments(self):
        self.differential([
            '#strict\n{ [[ $? -lt $(tool {a,b}\n) ]]\n} || { exit 4\n}',
            'y=$( [[ $(exec tool {a,b}\n) -lt $1 ]]\n);',
            'x=1; y=old; for i in 1 2 3; do echo "$y"; if [ "$x" = 1 ]; then x=2; else y=new; fi; done',
            'echo data >$(while read -r i; do tool ${#x}\necho $?\ndone <<<line\n)',
            'echo data >$(read -r i <<END\na*\nEND\n\n)',
            'echo data >$(echo "$@" | while read -r i; do :; done)',
            'echo data >$(until true; do case $? in dir/*) :;; *) :;; esac; done)',
            'for i in "$?"; do ! { continue; }; (exit 4); done',
            '[ ! = ! ]; test ! != a',
            '[ ! -a x ]; [ -f -a x ]; [ "(" -o a ]',
            'test "(" -z ")" -a a; test "(" "" ")" -a a',
            'test "(" -z "" ")" -o ""; test "(" ! -n "" ")" -a a',
            'test "(" ! a = b ")" -a a; [ 1 -a -o x ] || echo "$?"',
            'x=$(echo "! -a x"); [ $x ]; x=$(echo "( -z ) -a a"); test $x',
            'test -f a -a -a a; test -n a -a -o = -o; [ "(" -f a ")" ]',
            'test -f a -o -f missing -a -f missing; test -f a -a ! -f missing',
            'unset x; [[ "$x" = ${x=2} ]]',
            'x=$(echo 1); [ $x = 1 ]; [ $x -gt 0 ]; [ $? -eq 0 ]',
            'x=$(echo dir); test -d $x; [ ! -f $x ]',
            'for i in 1 2; do [ $i = 1 ] || continue; echo "$i"; done',
            'x=$(echo "a = a"); [ $x ]; x=$(echo "!"); test $x',
            'x=$(echo "a b"); [ $x = 1 ] || echo "$?"; [ -n $x ] || echo "$?"',
            'x=$(echo); test $x || echo empty; [ -z $x ]; test ! -z $x || echo "$?"',
            'x=$(echo out); echo data >$x; tool copy <$x',
            'x=$(echo "a b"); echo data >$x || echo "$?"; echo after',
            'x=$(echo); { echo no; } >$x || echo "$?"',
            'x=$(echo 1); test "(" $x -eq 1 ")" -a -f a -o -d missing',
            'x=$(echo a); test ! "(" $x = b ")"',
            'printf "data\\n\\n" >a; x=$(<a); echo "<$x>"; echo "$(<a)"',
            'if false; then echo no; else echo $?; fi',
            'if false; then :; elif [ $? -eq 1 ]; then echo yes; fi',
            'false || case a in b) :;; a) echo $?;; esac',
            'tool {a,{b,c}} a{b,c{d,e}}f {a,} {,a}b',
            'x=abc; case b in [a"-"z]) false;; *) echo ok;; esac',
            'case "*" in ["*"]) echo hit;; esac',
            r"""x='\*'; case '*' in $x) echo yes;; esac; [[ a != $x ]]""",
            'echo $((- -3)) $((0x))',
            'x="a:b"; for i in 1 2; do tool $x; IFS=:; done',
            'x=; for i in 1 2; do echo "$x"; echo "${x:=a}"; done',
            'f() { declare -x y=1; echo "$y"; }; f; echo "${y-u}"',
            'f() { local x; tool env; x=local; tool env; }; f; tool env',
            'unset x; echo "${x=w}" "$x"; echo "${x?required}"',
            'printf "%d" "" || echo "$?"',
        ], expanded=True)

    def test_nounset(self):
        self.differential([
            '#strict\nunset x; ' + command + '; echo unreachable'
            for command in ['echo "$x"', 'echo $x', 'echo "${#x}"', 'echo "${x%a}"',
                            '[ -n "$x" ] || echo no', '[[ $x == a ]] || echo no',
                            'case $x in *) echo no;; esac', 'for i in $x; do echo no; done',
                            'echo $((x+1))', '((x)) || echo no', 'echo no >"$x"',
                            'read -r y <<EOF\n$x\nEOF\n:', 'export x; echo "$x"',
                            'f() { local x; echo "$x"; }; f']
        ] + [
            '#strict\nunset x; [[ dir/*$x = $(echo err >&2) ]]',
            '#strict\nunset x; echo "$x" "$(echo err >&2)"',
            '#strict\nunset x; f() { echo "$x" $(tool fail); }; f a b',
            '#strict\nunset x; (echo "$x") || echo recovered',
            '#strict\nunset x; echo "${x:-d}" "${x-d}" "${x:+d}" "${x+d}"',
            '#strict\nunset x; echo "${x?required}"',
        ], expanded=True)

    def test_descriptors(self):
        cases = [
            'exec {A}>out; echo "$A"; tool fds; echo hi >&$A; tool x >&"$A"; exec {A}>&-; tool fds; tool copy <out',
            'exec {A}>out {B}>&1; echo "$A $B"; exec {A}>&-; exec {A}<a; echo "$A"; tool copy <&$A',
            'exec 3>&1; { exec 3>out; tool fds; } 3>a; echo hi >&3; f() { exec 4>&1; }; f 5>a; echo hi >&4; tool fds',
            'exec 3>out; exec 3>a {A}>z; echo "$A"; exec 4>q {A}>zz 5>missing/a || echo "$? $A"; tool fds',
            'exec 3<a; exec 3<missing || echo "$?"; read -r i <&3; echo "$i"; exec 3<&-; read -r i <&3; echo "$?"',
            '#strict\nexec 3>missing/a; echo no', '#strict\nexec {A}>&-; echo no', 'A=x; exec {A}>&-; echo "$?"',
            'x=$(exec {A}>out; echo "$A"; tool fds); echo "$x"; ( exec {A}>out; echo "$A"; ); echo a | exec 3>out; tool fds',
            'exec >out; echo one; tool two; exec >&2; exec <out; read -r i; exec 1>z; echo "$i"',
            'exec 3>&1 >out 2>&1; tool fail || :; echo hi >&3; exec >&3 3>&-; exec {A}>&1; echo z >&-; read -r i <&- || echo no; tool copy <out; tool fds',
            'exec <a; exec 200>out; tool fds; echo hi >&200; exec 200>&-; exec 10>out; exec {A}>z; echo "$A"',
            'unset u v; tool z >${u:=out}; echo "$u"; echo z >${u:=out}; echo "$u"; ( : ) >${v:=out}; echo "$v"',
            '#strict\nunset u; tool z >"$u" || echo "$?"; <"$u" || echo "$?"; ( : ) >"$u" || echo "$?"; echo z >"$u"; echo no',
            '#strict\nunset u; z=$(<"$u") || echo "$?"; exec 3>z 4>"$u"; echo no',
            'unset u; echo z >z >"$u"; tool z >zz >$u; echo z >&$u || echo "$?"; tool q >y >"$(tool x >&2; echo u)"',
            'x=3; exec 3>&1; echo hi >&$x; x=-; echo hi >&$x || echo "$?"; x=file; echo hi >&$x; tool copy <file; x=$(echo no); echo z 3>&"$x"',
            'exec 5<>out; echo hi >&5; tool copy <out; echo one >|out; echo two &>>out; tool copy <out; echo x >& out; tool copy <out',
            'for i in a b; do exec {A}>"$i"; echo "$A"; done; while read -r i <&3; do echo "$i"; done 3<a',
            'f() { exec {A}>"$1.lock"; echo "$A"; tool fds; exec {A}>&-; }; f one; f two; if f three; then tool fds; fi',
            'set -x; exec {A}>out; exec 3>&1; tool x >&$A; exec {A}>&- 3>&-; >z; <a; ( echo a ) >out',
            'x=$(echo 1); echo hi 3>&1 >&"$x"; exec 4<<<"$x word" 5<<END\n$x\nEND\ntool copy <&4; tool copy <&5',
        ]
        self.differential(cases, generated=len(cases))

    def test_network_targets(self):
        """A path that names a host is never opened as a file."""
        self.tool.write_text(f"#!{shutil.which('bash')}\necho ran\n")
        settings = {"Environment": [f"PATH={self.bin}"], "PassEnvironment": ["target"]}
        for body in ['tool >$target', 'tool <"$target" || :', 'echo x >"$target"', 'exec 3<>$target || :', 'x=$(<"$target") || :',
                     '{ tool; } >$target || :', 'tool >&$target']:
            program = convert(PLAIN + body + "\necho next\n", SHELL, Closure([self.bin]), settings, "ExecStartPre", "", runtime=True)
            for target in ("/dev/tcp/localhost/1", "/dev/udp/::1/53"):
                with self.subTest(body=body, target=target):
                    errors = bytearray()
                    self.assertEqual(run_program(encode("", 1, program), {"PATH": str(self.bin), "target": target}, errors), (b"", 203))
                    self.assertIn(f"{target}: only Bash can connect".encode(), errors)

    def test_arithmetic_errors(self):
        cases = [f"{setup}\n{line}" for setup in ("x=abc", "#strict\nx=abc") for line in (
            'echo $((1/0)); echo same\necho "next $?"', 'y=${x:1:-5} || echo caught\necho "next $?$y"',
            'f() { local x=in; echo ${x:1/0}; echo "$x"; }; f || echo no; x=new\necho "$x$?"',
            '(echo $((1/0)); echo same\necho in)\necho "next $?"', 'z=$(echo $((08))\necho in); echo "$z$?"\necho "$z"',
            'for i in a b; do\necho "$i"\nx=$((x=08))\necho in\ndone >out\necho "next $?$i$x"; tool copy <out',
            'set +e; false\n{ echo $((1/0)); echo same; }; echo same\nfalse\necho next',
            '(( 1/0 )) || echo caught; [[ 08 -eq 1 ]] || echo caught\necho "$?"',
            'tool <<END; echo "$((1/0))"; echo same\n$x\nEND\necho next', 'echo a | tool copy $((1/0)); echo same\necho "$?"',
            'while true; do echo $((1/0)); break; done || :; if x=$((1/0)); then :; fi\necho next; exec tool "$((1/0))"',
        )]
        self.differential(cases, generated=len(cases))

    def test_double_brackets(self):
        cases = [
            '[[ -n a && ! -z b ]] && echo yes; [[ -z a || -n b ]]; echo "$?"; [[ -z a && $(echo no >&2) ]]; echo "$?"',
            '[[ ! a && b ]]; echo "$?"; [[ ! a || b ]]; echo "$?"; [[ ! ( a && b ) || ! ! c ]]; echo "$?"',
            '[[ a || b && "" ]]; echo "$?"; [[ "" && a || b ]]; echo "$?"; [[ ( a || b ) && "" ]]; echo "$?"',
            'n=0; [[ a || $((n += 1)) ]]; [[ a && $((n += 2)) ]]; echo "$n"; unset u; [[ ${u:=x} && $u = x ]]; echo "$?"',
            '#strict\nunset u; [[ a || $u ]]; echo "$?"; [[ a && $u ]]; echo no',
            '[[ 08 -eq 1 || a ]]; echo "$?"; [[ ! ( 08 -eq 1 ) ]]; echo "$?"; [[ "" || $((1/0)) ]] || echo no\necho "$?"',
            'x=é; for i in "" a B é ab; do for j in a B "$x" ab z; do [[ $i < $j ]]; echo "$?"; [[ $i > "$j" ]]; echo "$?"; done; done',
            'for i in "" a ab-1 _ "a b" "a\nb" é; do [[ $i =~ ^[A-Za-z0-9_-]+$ ]]; echo "$?"; [[ ! $i =~ b ]]; echo "$?"; done',
            'x=aab; [[ $x =~ ^a+b$ && $x =~ ^a*.b?$ && ! $x =~ ^ab && $x =~ [^b]b && ! $x =~ [b-z][a-z] ]]; echo "$?"',
            '[[ -O a && -G a && ! -O missing && -c /dev/null && -p a || -b a || -S a ]]; echo "$?"; [[ -k /tmp ]]; echo "$?"',
            '[[ a -ef a && ! a -ef dir && a -nt missing && missing -ot a ]]; echo "$?"',
            'x="a b"; set -x; [[ ! ( -n $x && ! -z b ) || $x ]]; [[ ! ! -e a && a < b ]]; [[ x =~ ^x+$ ]]; [[ -a a || -h a ]]',
            'if [[ -e a && ( -d dir || -f dir ) ]]; then echo yes; fi; while [[ ${n:-0} -lt 3 && a ]]; do n=$((n + 1)); done; echo "$n"',
        ]
        for language in ("C", "C.UTF-8"):
            self.differential(cases, language, generated=len(cases))

    def test_arrays(self):
        cases = [
            'a=(x "y z"); a+=("" w); echo "${#a[@]}"; tool "${a[@]}"; echo "${a[*]}|$a|${a[1]}|${a[9]}"; for i in "${a[@]}"; do echo "$i"; done',
            'f() { a+=("$1"); }; for i in 1 2; do f "$i"; done; tool "${a[@]}"; ( a+=(sub); echo "${#a[@]}" ); echo "${#a[@]}"',
            "printf 'a\\0b\\n\\nc' >out; readarray -t a <out; tool \"${a[@]}\"; readarray a <out; tool \"${a[@]}\"; readarray -d '' a <out; tool \"${a[@]}\"",
            "readarray -t a <dir; echo \"$?${#a[@]}\"; a=(x); readarray -t a </dev/null; echo \"$?${#a[@]}\"; readarray a <missing || echo \"$?${#a[@]}\"",
            'IFS=, read -ra a <<<"a,b c,,d,"; tool "${a[@]}"; echo "${#a[@]}"; read -ra a <<<"  a\\ b  c "; tool "${a[@]}"',
            'read -r -a a </dev/null || echo "$?${#a[@]}"; read -ra a <<<"a\\ b"; tool "${a[@]}"; a=(1); read -ra a <dir || echo "${#a[@]}"',
            '#strict\necho "${a[@]}"; for i in "${a[@]}"; do echo no; done; a=(); echo "${#a[@]}"; echo "${a[*]}"; echo "${a[1]}"; echo no',
            '#strict\nif false; then a+=(1); fi; echo "${#a[@]}"; echo no', '#strict\ndeclare -a a; a+=(1); echo "${a[0]}$a"; a=(); echo "$a"; echo no',
            'a=($(echo 1; false)); echo "$?"; a+=(x $(exit 3)); echo "$?"; declare -a a=($(false)); echo "$?"; a=(z); echo "$?${#a[@]}"',
            'set -x; a=(x); a+=("$(echo b)" "c d"); tool "${a[@]}"; readarray -t a <<<"$a"', 'a=(1); a+=(2); echo $(( ${#a[@]} * 2 )); (( ${#a[@]} == 2 )) && echo two',
            'IFS=:; a=(1 "" 2); echo "${a[*]}"; IFS=; echo "${a[*]}"; b=("${a[@]}" "${a[*]}"); b+=("${b[@]}"); tool "${b[@]}"',
            'false; declare b; echo "$?"; declare b=$(false) c=2; echo "$?$b$c"; f() { declare b=in; echo "$b"; }; f; echo "$b"',
            # The value of a variable can name an array in arithmetic.
            'a=(3 4); b=(a); c=($(echo 6 7)); e=(); for n in a b c e a+1; do echo "$((n))$((n * 2 + 1))"; (( n == 3 )) && echo three; [[ $n -gt 3 ]] && echo more; done',
            'a=(3); for i in a; do x=abcdef; echo "${x:i}"; done; readarray -t a <<<5; for i in a; do echo "$((i))"; done',
            'a=(3 4); tool env; a+=(5); tool env; b=(6); tool env; readarray -t a </dev/null; tool env',
        ]
        self.differential(cases, generated=len(cases))

    def test_process_substitution(self):
        cases = [
            'tool cat <(echo a) <(echo b); tool <(true) --x=<(true); tool fds', 'tool copy < <(echo a; exit 3); echo "$?"; false; tool "$?" <(exit 4)',
            'while read -r i; do echo "$i"; tool fds; n=$((n + 1)); done < <(printf "a\\nb\\n"); echo "$n"; tool fds',
            'f() { tool copy <"$1"; tool fds; }; f <(echo a); { read -r i; echo "$i"; } < <(echo b); read -r i < <(echo c); echo "$i"',
            '#strict\ntool copy < <(false; echo no); if tool copy < <(false; echo ignored); then echo yes; fi; tool copy < <(set +e; false; echo on)',
            'x=out; tool copy < <(x=in; echo "$x"); echo "$x"; tool cat <(tool cat <(echo deep)); echo "$(tool cat <(echo capture))"',
            '(tool cat <(echo sub)); tool cat <(echo a) | tool copy; echo a | tool cat - <(tool copy); ! tool cat <(echo b); tool cat <(echo c) && echo and',
            'tool cat <(tool ignored) <(tool ignored | tool copy); tool ignored', 'exec 3< <(echo a); tool copy <&3; tool fds; exec tool cat <(echo b)',
            'tool cat <(tool fds) <(tool fds); exec {A}<a; tool cat <(tool fds)', 'x="a b"; tool --"$x"=<(true) "$x"<(true)', 'tool cat < <(echo "$(set -x; tool a)"; set -x; tool b)',
            'for i in 1 2; do tool cat <(echo "$i") || break; done; until tool cat <(echo until); do :; done; tool >out < <(echo x); tool copy <out',
        ]
        self.differential(cases, generated=len(cases))

    def test_strings(self):
        cases = [
            'x=abcdef; n=2; tool "${x:n}" "${x:$n:2}" "${x: -3}" "${x: -3:2}" "${x:1:-2}" "${x:9}" "${x:6}" "${x:0:99}" ${x:n+1}',
            'x=abc; echo "${x:1:-3}"; echo no', 'x=abc; echo "${x:1/0}"; echo no', 'x=abc; echo "${x:9:1/0}${unset:1/0}"', '#strict\nx=abc; unset y; echo "${x:9:y}"; echo "${x:1:y}"; echo no',
            'x=éàb; tool "${x:1}" "${x:0:1}" "${x: -1}" "${x^}" "${x^^}" "${#x}"',
            "x='a b c'; tool ${x:1} \"${x:1:3}\" pre${x: -1}post; tool copy <<<${x:2}",
            'x="hello World"; tool "${x^}" "${x^^}" "${x,}" "${x,,}" ${x^^}; x=; tool "${x^}" "${x,,}" "${x:0:1}"',
            '#strict\nunset x; echo "${x^^}"; echo no', '#strict\nunset x; echo "${x:0:1}"; echo no',
            'tool ~ ~/a ~/"b c" a~b x~ "~" \'~/a\' "$HOME"; x=~/dir; export y=~; tool "$x" "$y"; tool copy <<<~/a',
            'for i in ~ ~/b; do tool "$i"; done; [[ ~ == "$HOME" ]] && echo yes; case ~/a in "$HOME/a") echo yes;; esac',
            'f() { local x=~; tool "$1" "$x"; }; f ~/z; x=~ tool env; echo a >~/missing/file || echo no',
            'x=7; tool "$(( $(echo 6) / 2 + $x ))" "$(( ${x:0:1} * 2 ))" "a$(( ${#x} + $(( x + 1 )) ))b"',
            'echo from >"dir/a file"; d=$(echo dir); x=$(<"$d"/"a file"); y=$(<"$d/a file"); tool "$x" "$y"; x=$(<"$d"/missing) || echo no',
        ]
        self.differential(cases, generated=len(cases))
        self.differential(cases, "C.UTF-8", generated=len(cases))

    def test_unsafe_control_flow(self):
        for body in [
            'set', 'set -', 'set -o', 'set -v', 'set -C', 'set -- a', 'set +o', 'shopt', 'shopt -s extglob',
            'if [ -f a ]; then set +e; fi; false', '[ -f a ] && set -x; true',
            'for i in a b; do set +e; done; false', 'f() { [ -f a ] && return; set +e; }; f; false',
            'if tool $(set -e; false; echo a); then for i in $(set -e; echo a); do :; done; fi || true',
            'set -x; for i in $(if true; then echo a; fi); do :; done',
            'set -x; declare -a z=(a b)', 'set -x; case a$(<<<a tool copy) in *) :;; esac',
            "read -r i <<END\n${x:+''}\nEND\necho \"$i\"",
            'read -r i <<END\n$(read -r i <<END\n$(echo 2)\nEND\n\n)\nEND',
            'read -r i <<END\n$(read -r i <<END\n0x10\nEND\n)\nEND',
            'read -r i <<END\n$(read -r i <<END\n${#x}\nEND\n)\nEND',
            'read -r i <<END\n$(read -r i <<END\na\nEND\n)$(echo $(echo 2) "$@"\n)\nEND',
            'read -r i <<END\n$(read -r i <<END\n$#\nEND\n)\nEND',
            'read -r i <<END\n$(read -r i <<END\n[aZ]\nEND\n)\nEND',
            '[[ ${x%a}[aZ] -lt $([ -n ${#x} ]) ]]',
            'test -v x', '[ -t 1 ]', 'test -o pipefail',
            'test 1 -a -o errexit', 'test 1 -a -t 1', 'test ! -v x',
            'test 1 -o -O a', 'test 1 -a -N a', 'test ! -R x', 'test ! -G a',
            'until continue; do echo no; done', 'while break; do :; done',
            'f() { break; }; for i in a b; do f; done',
            'for i in a; do (continue); done',
            'for i in a; do echo hi | { break; }; done',
            'for i in a; do x=$(break); done',
            'f() { true; }; unset f; f', 'echo $((UID))',
            'unset y; tool ${y:-"p q" r}',
            '[[ a =~ (a) ]]', '[[ a =~ "$x" ]]', '[[ a =~ "a" ]]', r'[[ a =~ \. ]]', '[[ a =~ [z-a] ]]', '[[ a =~ a{2} ]]',
            '[[ -t 0 ]]', '[[ -v x ]]', '[[ a || -o errexit ]]', '[[ a =~ é ]]', '[[ a =~ [[:alpha:]] ]]',
            'a=(1); a[1]=2', 'a+=(x); echo ${a[@]}', 'a+=(x); echo "x${a[@]}"', 'a+=(x); echo "${a[-1]}"', 'a+=(x); echo "${a[@]:1}"',
            'a+=(x); a=y', 'a+=(x); unset a', 'readarray a b', 'readarray', 'readarray -n 1 a', 'read -a a b', 'read -ar a',
            'f() { local -a a; a+=(x); }; f', 'f() { declare -a a=(1 2); }; f', 'HOME+=(a)', 'a=(x); echo "$((a))"', 'a+=(x); [[ a -eq 1 ]]',
            'tool >(tool copy)', 'x=<(true)', 'for i in <(true); do :; done', '[[ -e <(true) ]]', 'a=(<(true)); a+=(b)',
            'set -x; tool <(true)', 'tool $x<(true)', 'x=a:~/b', 'echo x=~', 'echo ~$x', 'echo ~"/a"', 'echo ${x:-~}', '[[ $x == ~ ]]', 'echo ${x^^a}',
            "x=abc; p='#a'; a=(${x:$p:99} b)", 'echo a >${x:-$(echo b)}', 'echo a >$((n += 1))$x','a=(b c); echo "${#a}"', 'declare -a a=($x); echo "${a:-none}"', 'echo "${x:n++}"', 'tool copy <<END\n${x:1}\nEND', 'echo "${x:(n=2)}"', 'echo "${x:1:$(echo 1)}"',
            "trap 'echo $1' EXIT", "trap 'echo \"$*\"' EXIT", "trap 'echo $((1/0))' EXIT", "trap 'exit a b' EXIT", "trap 'return' EXIT",
            "trap 'echo \"${a[@]}\"' EXIT; a=(x)", "trap 'set -e' EXIT", "trap 'echo a' EXIT; set -e", "trap 'echo a' TERM",
            "trap 'echo a' EXIT TERM", "trap", "trap -p", "trap \"$x\" EXIT", "trap 'trap - EXIT' EXIT", "trap f EXIT; f() { true; }",
            "f() { true; }; trap f EXIT; f() { false; }", "set -e; trap 'echo a' EXIT; f() { false; }; f >out",
            "x=$(trap 'echo a' EXIT; { exit 3; } >out)", "x=$( (trap 'echo a' EXIT; { exit 3; } >out) )", "tool <(trap 'echo a' EXIT)", "trap 'f() { true; }' EXIT",
            "(trap 'echo a' EXIT; : $((1/0)))", "y=$(set -e; trap 'echo a' EXIT; : ${x?} || true)", "y=$(trap 'echo a' EXIT; n='1 b'; exit $n)", "set +e; (trap 'echo a' EXIT; : ${x?})",
            "set +e -u; (trap 'echo a' EXIT; true)", "true | { trap 'echo a' EXIT; }", "true | while true; do trap 'echo a' EXIT; break; done",
            "set -x; trap 'echo a' EXIT",
            'if tool; then f() { true; }; fi; f', '(f() { true; }); f', 'for i in a; do f; f() { true; }; done', 'PATH=$(tool); tool',
            'PATH=/bin; tool', 'HOME=a; echo ~', 'unset HOME', 'if tool; then T=tool; else T=true; fi; $T', 'for _ in a; do echo "$_"; done',
        ]:
            with self.subTest(body=body), self.assertRaises(Keep):
                convert(PLAIN + body + "\n", SHELL, Closure([self.bin]),
                        {"Environment": [f"PATH={self.bin}"]}, "ExecStartPre", "", runtime=True)

    def test_multiline_diagnostics(self):
        # Reduced cases in which Bash includes the substitution or the
        # expanded operand over several lines of a single diagnostic.
        cases = [
            'echo data >$(until true; do ((n += 1))\ndone\n)',
            '#strict\ni=one\nf() { echo data >$(read -r i <<END\n[aZ]\nEND\n)\n}\n{ (\nf one \'two words\'\n)\n} && { { test "$i" != $#\n} || { [ $(echo 2) = $# ]\n}\n}',
            'echo data >$(until true; do true\ndone\n)',
            '#strict\necho data >$(until true; do [ -n 2 ]\ndone\n)',
            '#strict\n[[ $(printf \'<%s>\\n\' a* a*\n)$(<a) -eq pre2"post" ]]',
            'echo data >$(for i in "$@"; do echo "$i"; done\n)[aZ]',
            '#strict\necho data >$(for i in [aZ]; do echo "$i"; done\n)',
            '#strict\n! { echo data >$(for i in $(<a); do echo "$i"; done\n)\n}',
            'echo data >$(read -r i <<END\na*\nEND\n)',
            '#strict\necho data >$(until true; do continue\ndone\n)',
            '#strict\necho data >$(y=$( [ $(<a) = "$@" ]\ntest -f ${x%a}\n);\n)',
            'echo data >$(echo "$@" | while read -r i; do :; done\n)',
            '#strict\necho data >$(! { echo 2 0x10\n[ -n $x ]\n}\n)',
            '#strict\n[[ $(exec tool a*\n) -lt "$?""$x"dir/*$(echo 2) ]]',
            "echo data >$(for i in dir/*; do printf '<%s>\\n' 'p q' 0x10\nx=a tool env\ndone\n)",
            "#strict\n[[ $# -eq $(printf '<%s>\\n' a* 0x10\n) ]]",
            'echo data >$(! { test -f 2\nfalse\n}\n)',
            'test $(<a) != $(echo data >$(for i in $1; do echo "$i"; done\n)\n)',
            "#strict\necho data >$(for i in [aZ]; do printf '<%s>\\n' 0x10 $(echo 2)\n[ -n ${x%a} ]\ndone\n)",
            'echo data >$(until true; do case $? in dir/*) ;; *) ;; esac\ndone\n)',
            '#strict\necho data >$(echo "$@" | while read -r i; do :; done\n)',
            '#strict\necho data >$(while read -r i; do echo data >$#\n[ ${x%a} -lt $((n + 1)) ]\ndone <<<line\n)',
            '#strict\necho data >$(until true; do false\ndone\n)',
            "echo data >$(until true; do printf '%q' 'p q'\ndone\n)",
            'f() { echo data >$(for i in $(<a); do echo "$i"; done\n)\n}\n! {\nfor i in \'p q\'; do f one \'two words\'\necho "$i" | while read -r i; do :; done\ndone\n}',
            '#strict\necho data >$(if ((n += 1))\nthen for i in ${x%a}; do echo "$i"; done\nelse echo $?\nfi\n)',
            'echo data >$(for i in $(<a); do tool "$i"\nfor i in a; do echo "$i"; done\ndone\n)',
            'i=one\necho data >$(until true; do [[ "$x" -lt "$i" ]]\ndone\n)',
            'echo data >$({ true\n} | { while read -r line; do :; done;\n}\n)',
            '[[ "$?" -lt $(printf \'<%s>\\n\' $? $(echo 2)\n) ]]',
            '#strict\nf() { [[ $(<a) -eq $(exec tool {a,b}\n) ]]\n}\nif f a; then echo yes; fi',
            'x=\'a b\'\necho data >$(for i in ${x%a}; do true\nexec tool "$x"\ndone\n)',
            '#strict\necho data >$({ test a* = "$@"\n} | { while read -r line; do :; done;\n}\n)',
            'echo data >$(y=$(\ncase $1 in 0x10) ;; *) ;; esac\n);\n)',
            "[[ a -eq $(printf '<%s>\\n' ${#x} ''\n) ]]",
            '#strict\necho data >$(y=$( echo $?\ntool $#\n);\n)',
            '! {\necho data >$(for i in [aZ]; do echo "$i"; done\n)\n}',
            "echo data >$({ printf '%q' ''\n} | { while read -r line; do :; done;\n}\n)",
            "(\n[[ $(echo 2) -lt $(printf '<%s>\\n' $x a\n) ]]\n)",
        ]
        self.differential(cases, generated=len(cases))

    def test_array_assignment_status(self):
        self.differential([
            'z=($(false) b); echo unreachable',
            'z=($(false) $(echo ok)); tool "${z[@]}"',
            'declare -a z=($(false) b); tool "${z[@]}"',
            'unset x; z=("${x:-$(false)}"); echo unreachable',
        ])

    def test_expansion_order(self):
        self.differential([
            'test -n "$(echo shown >&2)" 2>out; tool copy <out',
            'x=$(echo first >>log) tool "$(echo second >>log)"; tool copy <log',
            'x=a tool "$x"', 'a=0; export a=1 b=$a; echo "$b"',
            'a=0; f() { local a=1 b=$a; echo "$b"; }; f',
            'f() { local y=$(echo shown >&2) 2>out; }; f; tool copy <out',
            'f() { echo "$1"; }; f "$(echo shown >&2)" 2>out; tool copy <out',
            'read -r x <<<"$(echo a; echo shown >&2)" 2>out; echo "$x"; tool copy <out',
            'printf %s "$(echo a >&2)" >"$(echo out; echo b >&2)" 2>dir/z; tool copy <out',
            'unset x; f() { echo "$1" "$x"; }; f "$x" <<<"${x:=a}"',
            'f() { local x=$x z=${x:=q}; echo "$x$z"; }; x=; f',
            'exec 2>/dev/null; unset x; : "${x?$(exit 4)}"', 'exec 2>/dev/null; unset x; : "${x?$(true)}"',
            "x='*'; tool $x $(echo data >new); tool <new", "x='*'; for i in $x $(echo data >new); do echo $i; done",
            "x='*'; a=($x $(echo data >new)); tool \"${a[@]}\"", "x='a*'; y=; tool $x ${y:=b*} $y $x",
            'f() { echo "$?$1"; }; x="p q"; false || f "$x"; false || f "$*"; false || f "$(false)"; false || f a',
            'export x=1 >"$(echo out)"; tool env; export y=$(tool fail) 2>out; echo $?',
            'y=$(echo a; x=q tool "$x" $(echo c)); echo "$y"',
        ])

    def test_traces(self):
        self.differential([
            r'''x='a b'; set -x; echo one 'two words' "" "$x" '#a' a#b "'" - 'a=b' % "it's" $x; [[ -L a ]] || [[ -h b ]] || :''',
            r'''set -x; x=1 y='a b' z=; x=a tool env; export v=1 w='a b' q; export v''',
            r'''set -x; f() { local p=$1 q="a b" r; return 3; }; f 'a b' || :''',
            r'''set -x; f() { local p=$1 q="a b" r; declare -x k=1 l; echo "$p$q"; return 3; }; f 'a b' || :''',
            r'''x='p q'; set -x; for i in $x "b c" $(echo 1  2) {a,b}	z; do :; done''',
            'set -x; x=1; case $x"$(echo  hi)" in "$(echo b)") ;; *) true;; esac',
            r'''x='a b'; set -x; [[ -n $x ]]; [[ ! -e /nope ]]; [[ $x == "b*"c* ]] || : ; [[ ! a = b ]]; [[ 1 -lt 2+3 ]]''',
            r'''p='a*b c'; set -x; [[ x != "a*" ]]; [[ x != a"b c-]"*'?'[a"-"z] ]]; [[ x != "$p"z ]]; [[ x != $p ]]; [[ x != "~!^,." ]]; [[ x != "#%/&;:=()|+@" ]]; [[ x != "" ]]''',
            r'''p=$(echo 'a*b(c).:=|'); set -x; [[ x != "$p"z ]]; [[ x != $p ]]; [[ "$p" == "$p" ]]''',
            'set -x; [ -e /nope ] || test 1 = 1; (( x = 1 + 2 )); ((x>$x)) || :; (( $(echo 3) > 2 )); n=$(( $x * 2 )); ((  n  )); (( n - 6 )) || echo z',
            'set -x; y=$(echo "$(echo hi)"); ( cd dir; true ); { echo grp; } >/dev/null; echo a | tool copy; ! false',
            r'''x=2; set -x; a=(1  'b c' $x); echo "${a[@]}"''',
            'set -x; IFS=, read -r u v <<<"a,b"; echo "$u"; z=$(</dev/null); unset z; while false; do :; done; >/dev/null',
            r'''set -x; printf '%s\n' "${x:-def}" "${nope:-$(echo d)}"; set +x; echo quiet; set -x; exit 0''',
            'set -x; n=0; while (( n < 2 )); do n=$((n+1)); [ $n = 1 ] && continue; break; done; umask 022; cd dir; false || true; exec tool ok',
        ], expanded=True)

    def test_shell_options(self):
        self.differential([
            'n=0; shopt -pq inherit_errexit && n=1; shopt -s inherit_errexit; x=$(echo a); echo "$x"; (( ! n )) && shopt -u inherit_errexit',
            'set +e; [ -f a ] && set -f; set +f; tool a*; if [ -f z ]; then shopt -s nullglob; fi; echo ok; shopt -s nullglob; tool z*',
            'set -e; echo $?; set +e; false; echo $?; set -e; false; echo no',
            'set +e; f() { false; echo in; set -e; }; f; echo mid; false; echo no',
            'set +e; (set -e; false; echo no); echo "$?"; false; echo "$?"; x=$(set -e; false; echo no); echo "$x$?"',
            'set -euo pipefail; false | true || echo c; unset q; (echo "$q") || echo "u$?"; set +u; echo "$q."; set +o pipefail; false | true; echo end',
            'if set +e; then false; echo x; fi; false; echo y; set -e; if (set -e; false; echo ig); then :; fi; if x=$(set -e; false; echo ig); then echo "$x"; fi',
            'if [ -f a ]; then set +e; else set +e; fi; false; echo y',
            'if [ -f a ]; then :; else set +e; exit 1; fi; false; echo y',
            'for i in 1 2; do set +e; false; set -e; done; echo ok; false; echo no',
            'f() { [ -f a ] || { set +e; return 1; }; set +e; }; f; false; echo ok',
            'while true; do set +e; break; done; false; echo ok',
            'shopt -s inherit_errexit; x=$(false; echo a) || echo "f$?"; y=$(false; echo a); echo no',
            'shopt -pq inherit_errexit && echo on; shopt -s inherit_errexit; shopt -q inherit_errexit nullglob || echo "$?"; shopt -u inherit_errexit; x=$(false; echo a); echo "$x"',
            'shopt -s nullglob; tool z*; shopt -u nullglob; tool z*; set -f; tool a*; set +f; tool a*; (set -f; tool a*); tool a*',
        ], expanded=True)

    def test_trace_contexts(self):
        self.differential([
            'set -x; (echo a >&2) 2>out; tool copy <out; { echo b; } 2>out; tool copy <out; test -n a 2>out; tool copy <out; tool fail 2>out || tool copy <out',
            r'''set -x; for i in "$(echo "a b" 'c')" $((1+2)) $(tool 2>/dev/null) $(tool copy < a) $(<a) $(echo a | tool copy) $(echo a && echo b) $(tool x 2>&1 >>out); do break; done''',
            'set -x; for i in; do :; done; for i in a* [aZ]; do :; done',
            'set -x; read x y; echo "$x$y"; read x; echo "$x"; read x || echo "$?"',
            'set -x; f() { echo "$@"; }; f a \'b c\' ""; f >out; f \'a\nb\' | tool copy',
            'set -ex; x=$(tool fail); echo no',
            'set -ex; tool fail; echo no',
            'set -x; if [ "$x" = inherited ]; then echo y; elif [ -f a ]; then :; fi; [ -f a ] && [ ! -d a ] && echo z',
            'set -x; test "$x" -eq 2; echo $?',
            'set -x; echo a >$x; echo "b" >"$(echo out)"; tool copy <out',
            r'''set -x; echo $x$(echo 'a  b')  "${x%h*}" *; x=(a b); echo ${#x[@]}''',
            'set -x; until read -r l; do :; done; echo "$l"; set +ex; false; echo "$?"',
            'x=$(tool invalid); set -x; tool "$x"; y=$x; [[ $x != "$x" ]] || :',
        ], expanded=True)

    def test_replacements(self):
        self.differential([
            'x=abcabc; echo "${x/#a/z}" "${x/%c/z}" "${x/#/z}" "${x/%/z}"',
            'x=abcabc; p=$(echo "#a"); echo "${x/$p/z}" "${x/"$p"/z}" "${x/"#"a/z}"',
            'x=abcabc; p=$(echo "%c"); echo "${x/$p/z}" "${x/"$p"/z}" "${x/"%"c/z}"',
            'x="#a#a"; echo "${x//#a/z}" "${x/"#"a/z}" "${x/#a/z}"',
            'x="a&b"; y=$(echo "&"); echo "${x//a/"$y"}" "${x//a/$y}"',
            r'''x=abc; echo "${x/a/&}" "${x/a/\&}" "${x/a/\\&}" "${x/a/"&"}" "${x/a/'&'}"''',
            r'''x=abc; y=$(echo '\&'); echo "${x/a/$y}" "${x/a/"$y"}"''',
            r'''x='a\b'; p=$(printf %s '\'); echo "${x//$p/*}"''',
            'unset x; echo "${x//*/z}" "${x/#/z}" "${x/%/z}"',
            'x=; echo "${x//*/z}" "${x/#/z}" "${x/%/z}"',
            'unset x; read -r y <<<"${x//*/\'a b\'}"; echo "$y"',
            'unset x; f() { tool "$1"; }; f "${x/%/"*"}"; echo ok >out${x/%/?}',
        ])

    def test_generated_regressions(self):
        cases = [
            "#strict\np=$(printf %s '')\n[[ ! $? -le 'p q' ]]",
            "#strict\np=; q=; [[ ! $? -le 'p q' ]]",
            'unset x; echo "${x?}"',
            'unset x; echo "${x:?}"',
            'unset x; echo "${x:?$*}"',
            'unset x; echo "${x?$?}"',
            'unset x; p=a; echo "${p/a/${x?$?}}"',
            'unset x; printf -- :: $(tool fail) ${x?$?} dir/*',
            'x=08; printf -- ":%d:" "$x"',
            '#strict\nx="\\\\*"; [[ ! pre"$x"post -le "p q" ]]',
            '#strict\nx="\\\\"; [[ ! pre${x%a}post -lt "p q" ]]',
            'z=$(printf %s ") -a -s"); [ "(" -c -e -a -S $z ] && echo yes || echo "$?"',
            'z=$(printf %s ") -a dir"); test "(" -f -u -a -r $z && echo yes || echo "$?"',
            *[f'n=3; k=$(echo -2); echo "$(({text}))" "$n"' for text in (
                "5-$k", "5+$k", "n-$k", "5-$k-$k", "(n)-$k", "2*-$k", "5+$k+n", "-$k", "- $k", "5 - $k * 2", "-- n", "n---1",
                "n-- - $k")],
            'n=3; k=$(echo -2); (( n-$k == 5 )) && echo yes; [[ n-$k -eq 5 ]] && echo yes; echo "${HOME:0-$k:1}"',
            *[f"printf '{text}' 5 6; echo; echo -e '{text}'" for text in (
                r'\"%s\"', r'\?', r"\8%d", r"\%d", r"\%%", r"\0101%d", r"\x414", r"%s\\", r"%s\\\"")],
            r"""printf "it\'s %s" ok""",
            *[f"c=$(printf '{number}'); [ \"$c\" -eq 5 ] || echo \"$?\"; [[ $c -eq 5 ]] || echo \"$?\"; (exit \"$c\"); echo \"$?\""
              for number in (r"5\r", r"\r5", r"5\n5", r"5\v", r"5\302\240", r" 5\t")],
            'y=0; f() { for i in 1 2; do echo "$y"; g; done; }; g() { x=1; }; f; g() { y=2; }; f',
            'x=1; f() { local x=2; g; echo "$x"; }; g() { local x; unset x; echo "${x-gone}"; }; f; echo "$x"',
            '{ echo $((1/0)); } 2>out\necho next', 'f() { echo "$((08))"; }; f 2>out\necho next', '#strict\nunset x; { echo "$x"; } 2>out',
            'k=+2; n=$(echo 3)\necho "${HOME:k+$k:1}"\necho "$n$k"',
            *["k=2; c=$(echo k=k+1)\n" + body + '\necho "$k"'
              for body in ('echo "$k${HOME:$c:1}$k"', 'echo "$k" "${HOME:1:c}" "$k"', '[[ $k == "${HOME:c:1}" || $k == 3 ]] && echo yes',
                           'for i in "${HOME:c:1}" "$k"; do echo "$i$k"; done', 'f() { echo "${HOME:c:1}"; }; f', 'k=9 tool "${HOME:c:1}"')],
            *["trap 'echo \"$?\"' ERR\nx=a; p=$(echo a); c=$(echo x=3)\n" + body + '\necho "$x"' for body in ('echo "$((c + 1))"', 'echo "${HOME:c:1}"')],
            'tool level | tool copy; { :; tool level; } | tool copy; : | tool level; (tool level) | tool copy; tool level',
        ]
        self.differential(cases, generated=len(cases))

    def test_generated_operators(self):
        self.assertEqual(set(service_words.PARAMETER_OPS),
                         set(script_cases.DEFAULTS + script_cases.TRIMS + script_cases.REPLACE
                             + script_cases.CASES + script_cases.SLICES + ("length",)))
        self.assertEqual(set(service_tests.ARITHMETIC_WRITES), set(script_cases.ASSIGN + ["++", "--"]))
        for table in (service_options.SET_NAMES, service_options.SHOPT_NAMES, service_options.SET_FLAGS):
            for name in table:
                self.assertRegex(" ".join(script_cases.SETTINGS), rf"-\w*{name}|\b{name}\b")
        self.assertEqual(set(service_tests.COMPARISONS), set(script_cases.COMPARE))
        self.assertEqual({*service_tests.FILE_TESTS, *service_tests.RARE_TESTS, "-n", "-z", "<", ">"},
                         set(script_cases.DOUBLE + script_cases.ORDER))
        self.assertTrue(set(script_cases.DOUBLE) - {"-O", "-G"} <= set(script_cases.UNARY))
        self.assertTrue(set(script_cases.COMPARE) <= set(script_cases.BINARY))

        redirects = " ".join(script_cases.OPENS + script_cases.CLOSES)
        for operator in ("<", ">", ">>", "<>", ">|", "<&", ">&", "&>", "&>>", "<<<"):
            self.assertRegex(redirects, rf"(?<![<>&]){re.escape(operator)}(?![<>&|])")

    def test_generated(self):
        seed = int(os.environ.get("SCRIPT_SEED", "33891"))
        count = int(os.environ.get("SCRIPT_CASES", "300"))
        print(f"script seed {seed}", flush=True)
        grammar = Grammar(seed)
        language = os.environ.get("SCRIPT_LOCALE", "C")
        self.differential((grammar.script() for _ in range(count * 5)), language, generated=count)

    def test_long_running_start(self):
        closure = Closure([self.bin])
        for body in [
            "x=one; tool",
            "if tool; then true; fi",
            "if tool; then exec tool; else exec tool; fi",
            "for i in *; do tool; done",
            "for i in *; do tool; done; exec tool",
            "f() { tool; }; ! f",
            "x=$(tool); exec tool",
            "(tool); exit 0; exec tool",
            "tool || exec tool",
            "if test -f flag; then exec tool; fi",
            "if test -f flag; then exec tool; else tool; fi",
            "tool; if test -f flag; then exec tool; fi",
            "if test -f flag; then tool; fi; exec tool",
            "if test -f flag; then tool || true; fi",
            "if test -f flag; then tool; exec tool; else exec tool; fi",
        ]:
            for kind in (None, "simple", "exec", "notify", "oneshot"):
                with self.subTest(body=body, kind=kind):
                    settings = {"Environment": [f"PATH={self.bin}"]}
                    if kind:
                        settings["Type"] = [kind]
                    args = (PLAIN + body + "\n", SHELL, closure, settings)
                    program = convert(*args, "ExecStartPre", "", runtime=True)
                    self.assertEqual(convert(*args, "ExecStart", "", runtime=True), program)

    def test_bash_equivalence(self):
        # A shebang would replace argv[0] with the path to the script.
        subprocess.run(["cc", "-x", "c", "-", "-o", self.tool], check=True, text=True,
                       input=r"""
            #include <signal.h>
            #include <stdio.h>
            #include <stdlib.h>
            #include <string.h>
            int main(int argc, char **argv) {
                for (int i = 0; i < argc; ++i)
                    printf("%zu:%s", strlen(argv[i]), argv[i]);
                const char *keys[] = {"OPTIONS", "STATE_DIRECTORY", "a", "b", "x", "y", "names", NULL};
                for (int i = 0; keys[i]; ++i) {
                    const char *value = getenv(keys[i]);
                    if (value)
                        printf(" %s=%s", keys[i], value);
                }
                if (getenv("SHELL_DETAILS")) {
                    const char *shell[] = {"PWD", "SHLVL", "_", NULL};
                    for (int i = 0; shell[i]; ++i) {
                        const char *value = getenv(shell[i]);
                        if (value)
                            printf(" %s=%s", shell[i], value);
                    }
                }
                printf("\n");
                if (!strcmp(argv[1], "signal")) raise(SIGTERM);
                return atoi(argv[1]);
            }
        """)
        for name in ("basename", "dirname"):
            (self.bin / name).symlink_to(shutil.which(name))
        closure = Closure([self.bin, *(p.resolve() for p in self.bin.iterdir())], self.bin)
        if sys.platform == "darwin":
            # The differential test runs the host compiler's output and
            # host coreutils. Only these fixtures can be Mach-O binaries.
            closure.formats += (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")
        env = {"PATH": str(self.bin), "OPTIONS": "left  right", "STATE_DIRECTORY": "/var/lib/s"}
        settings = {"Environment": [f'PATH={self.bin} "OPTIONS=left  right"'], "StateDirectory": ["s"],
                    "UnsetEnvironment": ["a b x y names"]}
        for body in [
            """x='b c'; tool 0 "a"b 'a'b a"b"c "a"$x""",
            "tool 0 first; tool 7 middle; tool 0 last",
            "tool 7 fail || true; tool 2 fail || :; exec tool 0 end",
            "tool 7 fail || :",
            'x=""; tool 0 $x "$x" $x"$x" ${x}end "$x$x"',
            'a="  first\tsecond  "; b=$a; tool 0 pre${b}post "$b" $a$b',
            'x=one y="$x two"; exec tool 0 --value="$y" $y',
            r"""tool 0 'a "quote"' 'x\y' '$HOME' '%n' ';' "" """,
            r'''tool 0 "\$HOME" "quoted \"word\"" "a\\b"''',
            'tool 0 $OPTIONS "$OPTIONS" "$STATE_DIRECTORY/file"',
            'a=""; if [ -n "$a" ]; then unknown; elif test "$a" = ""; '
            'then a=ok; else false; fi; tool 0 "$a"',
            'if ! [ "$OPTIONS" != "left  right" ]; then tool 0 ok; else false; fi',
            'if test -z ""; then tool 4 fail; fi; tool 0 skipped',
            'declare -a names=(); if [[ ${#names[@]} -gt 0 ]]; then unknown; fi; tool 0 empty',
            'names=(); tool 0 "${#names[*]}" "${#names[@]}"',
            'set -f; x="* ?"; tool 0 $x "$x"',
            'tool 0 "$(dirname \'/a///b///\')" "$(basename \'a b/\')" '
            '"$(dirname foo)" "$(basename /)" "$(basename \'\')"',
            f"{self.tool} 0 before \\\n  after # comment\nexec tool 0 end",
        ]:
            for header in (PLAIN, STRICT):
                with self.subTest(body=body, strict=header == STRICT):
                    script = header + body + "\n"
                    bash = subprocess.run([shutil.which("bash")], input=script.encode(), env=env,
                                          capture_output=True)
                    program = convert(script, SHELL, closure, settings, "ExecStartPre", "", runtime=True)
                    self.assertEqual(run_program(encode("", 1, program), env),
                                     (bash.stdout, bash.returncode), bash.stderr.decode())
                    lines = convert(script, SHELL, closure, settings, "ExecStartPre", "")
                    self.assertEqual(run_commands(lines, env), (bash.stdout, bash.returncode),
                                     bash.stderr.decode())

        env["SHELL_DETAILS"] = "yes"
        del settings["UnsetEnvironment"]
        files = [self.store / name for name in ("regular", "empty", "link", "dangling", "missing")]
        files[0].write_text("value")
        files[1].touch()
        files[2].symlink_to(files[0])
        files[3].symlink_to(files[4])
        bodies = [
            'x=$(tool 0 capture); echo "$x"; (tool 0 sub)',
            'x=$(echo first; tool 0 last); echo "$x"; (true; tool 0 last)',
            'OPTIONS=changed; x=local; tool 0 "$x"; exec tool 0 "$OPTIONS"',
            'OPTIONS=changed; x=local; exec tool 6 "$x"',
            'x=local; tool signal; tool 0 skipped',
            'x=local; exec tool signal',
            'if [ -f / ]; then tool 2; else exec tool 0; fi',
            'x=local; tool signal || true; tool 0 ran',
            'x=local; tool 19 || true',
            'if test -e /; then tool 17; fi; tool 0 skipped',
            'if ! [ -e / ]; then tool 9; fi',
            'if [ ! -d / ]; then tool 1; elif test -e /; then '
            'if test ! -f /; then tool 0 yes; else tool 3; fi; else tool 4; fi',
        ]
        for path in [*files, self.bin, self.tool]:
            for op in ("-e", "-f", "-d", "-h", "-L", "-s", "-r", "-w", "-x"):
                bodies.append(f'if [ {op} "{path}" ]; then tool 0 yes; else tool 0 no; fi')
        cases = [(body, {}) for body in bodies]
        # The process may already be in a shell.
        cases += [(body, {"SHLVL": level}) for body in bodies[:6] for level in ("0", "1", "42", "998")]
        for body, extra in cases:
            with self.subTest(body=body, extra=extra):
                script = PLAIN + body + "\n"
                bash = subprocess.run([shutil.which("bash")], input=script.encode(), env=env | extra,
                                      capture_output=True)
                program = convert(script, SHELL, closure, settings, "ExecStartPre", "", runtime=True)
                self.assertEqual(run_program(encode("", 1, program), env | extra),
                                 (bash.stdout, bash.returncode), bash.stderr.decode())


if __name__ == "__main__":
    unittest.main()
