"""Exercise the installed Exec syntax and the decision to keep a wrapper."""

import json
import os
import stat
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from snippets import parse_bash
from unit_scripts import Closure, Keep, PHASES, convert, encode, rewrite


SHELL = "/nix/store/bash/bin/bash"
PLAIN = f"#!{SHELL}\nset -e\n\n"
STRICT = f'#!{SHELL}\nset -o errexit\nset -o nounset\nset -o pipefail\n\nexport PATH="$PATH"\n\n'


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


def redirected(args, env):
    """Apply the encoded operations in an isolated descriptor table."""
    program = r"""
import json, os, sys
command, *args = json.loads(sys.argv[1])
try:
    for how, fd, target in args.pop():
        if how == ">&":
            if target != fd:
                os.dup2(target, fd)
            continue
        if how == "here":
            source, writer = os.pipe()
            os.write(writer, target.encode())
            os.close(writer)
        else:
            output = os.O_WRONLY | os.O_CREAT
            flags = {"<": os.O_RDONLY, ">": output | os.O_TRUNC, ">>": output | os.O_APPEND}
            source = os.open(target, flags[how], 0o666)
        if source == fd:
            os.set_inheritable(fd, True)
        else:
            os.dup2(source, fd)
            os.close(source)
    if command == "echo":
        os.write(1, args[0].encode())
    elif command != ":":
        os.execv(command, args[0])
except OSError:
    sys.exit(1)
"""
    return subprocess.run([sys.executable, "-c", program, json.dumps(args)],
                          env=env, capture_output=True)


def run_program(data, env, errors=None):
    version, _, _, bindings, steps = json.loads(data)
    assert version == 1
    env = {key: bindings.get(key, value) for key, value in env.items()}
    env["PWD"] = os.getcwd()
    log = bytearray()

    def predicate(op, path):
        modes = {"-r": os.R_OK, "-w": os.W_OK, "-x": os.X_OK}
        if op in modes:
            return os.access(path, modes[op], effective_ids=os.access in os.supports_effective_ids)
        try:
            info = os.stat(path, follow_symlinks=op not in ("-L", "-h"))
        except OSError:
            return False
        return {"-e": True, "-f": stat.S_ISREG(info.st_mode), "-d": stat.S_ISDIR(info.st_mode),
                "-s": info.st_size > 0, "-L": stat.S_ISLNK(info.st_mode),
                "-h": stat.S_ISLNK(info.st_mode)}[op]

    def run(steps):
        for op, *args in steps:
            if op == "if":
                test, path, yes, no = args
                status = run(yes if predicate(test, path) else no)
                if status is not None:
                    return status
            else:
                path, *rest = args
                if op == "exec":
                    env.pop("_", None)
                    env["SHLVL"] = "0"
                else:
                    env["_"] = path
                    env["SHLVL"] = "1"
                if path in (":", "echo") or len(rest) == 2:
                    result = redirected(args, env)
                else:
                    result = subprocess.run(rest[0], executable=path, env=env, capture_output=True)
                if errors is not None:
                    errors.extend(result.stderr)
                log.extend(result.stdout)
                code = result.returncode
                if op == "exec":
                    return code
                if code and op != "ignore":
                    return code if code > 0 else 128 - code

    status = run(steps)
    return bytes(log), status or 0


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
        self.assertEqual(text, unit + f"X-Epitaph-Program={path}\n")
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
        for setting in ("AmbientCapabilities=CAP_DAC_OVERRIDE",
                        "PAMName=login", "EnvironmentFile=/run/env"):
            original = unit + setting + "\n"
            actual, kept = rewrite(original, SHELL, closure, "/true", programs=programs)
            self.assertEqual(actual, original)
            self.assertTrue(kept)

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

        for body in ["tool <<EOF", "exec >out", "if test -e /; then tool; fi >out", "tool >$unknown",
                     "tool <<EOF\n$unknown\nEOF", "tool <<<$(bad)", "echo -e hi",
                     "tool >&-", "tool <&3", "tool >/dev/tcp/example/1", "printf hi >out"]:
            with self.subTest(body=body), self.assertRaises(Keep):
                convert(PLAIN + body + "\n", SHELL, closure, settings, "ExecStartPre", "", runtime=True)

    def test_long_running_start(self):
        closure = Closure([self.bin])
        for body, safe in [
            ("x=one; tool", False),
            ("if test -f flag; then exec tool; fi", True),
            ("if test -f flag; then exec tool; else tool; fi", False),
            ("tool; if test -f flag; then exec tool; fi", False),
            ("if test -f flag; then tool; fi; exec tool", True),
            ("if test -f flag; then tool || true; fi", False),
            ("if test -f flag; then tool; exec tool; else exec tool; fi", True),
        ]:
            for kind in (None, "simple", "exec", "notify", "oneshot"):
                with self.subTest(body=body, kind=kind):
                    settings = {"Environment": [f"PATH={self.bin}"]}
                    if kind:
                        settings["Type"] = [kind]
                    args = (PLAIN + body + "\n", SHELL, closure, settings)
                    convert(*args, "ExecStartPre", "", runtime=True)
                    if safe or kind == "oneshot":
                        convert(*args, "ExecStart", "", runtime=True)
                    else:
                        with self.assertRaisesRegex(Keep, "non-oneshot"):
                            convert(*args, "ExecStart", "", runtime=True)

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
        for body in bodies:
            with self.subTest(body=body):
                script = PLAIN + body + "\n"
                bash = subprocess.run([shutil.which("bash")], input=script.encode(), env=env,
                                      capture_output=True)
                program = convert(script, SHELL, closure, settings, "ExecStartPre", "", runtime=True)
                self.assertEqual(run_program(encode("", 1, program), env),
                                 (bash.stdout, bash.returncode), bash.stderr.decode())


if __name__ == "__main__":
    unittest.main()
