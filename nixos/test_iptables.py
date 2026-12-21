"""Check which iptables commands go into a batch, and the status expected
of each. The guest test `nixos::iptables_batches` compares both with the
kernel."""

import json
from pathlib import Path
import shlex
import shutil
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import iptables_cases
from iptables_cases import HANDWRITTEN, VALUES, Generator, statuses
from iptables_rules import FAILED, MATCHES, TARGETS, VERSION, Ruleset, Unknown, parse
import unit_scripts
from unit_scripts import PHASES, Closure, rewrite


SHELL = "/nix/store/bash/bin/bash"
HELPERS = iptables_cases.HELPERS
MANY = iptables_cases.MANY


def follow(*lines, family=4):
    """The status of each command, or None for the first unknown one."""
    rules, result = Ruleset(), []
    for line in lines:
        try:
            result.append(rules.run(parse(family, shlex.split(line))))
        except Unknown:
            return [*result, None]
    return result


class Iptables(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = Path(tmp.name).resolve()
        self.package = self.store / f"hash-iptables-{VERSION}"
        self.bin = self.package / "bin"
        self.bin.mkdir(parents=True)
        program = self.bin / "xtables-nft-multi"
        program.write_bytes(b"\x7fELF")
        program.chmod(0o755)
        for name in ("iptables", "ip6tables", "iptables-nft", "iptables-save", "iptables-restore",
                     "ip6tables-restore", "iptables-nft-restore", "ip6tables-nft-restore", "tool"):
            (self.bin / name).symlink_to(program.name)

    def compile(self, body, *, key="ExecStart", settings=""):
        """The steps of a script in a service."""
        package = self.store / f"hash-unit-script-fw-{PHASES[key]}"
        script = package / f"bin/fw-{PHASES[key]}"
        script.parent.mkdir(parents=True, exist_ok=True)
        script.write_text(f"#!{SHELL}\nset -e\n\n{body}\n")
        script.chmod(0o755)
        unit = f"[Service]\nType=oneshot\nEnvironment=PATH={self.bin}\n{settings}{key}={script}\n"
        programs = self.store / "programs"
        shutil.rmtree(programs, ignore_errors=True)
        text, kept = rewrite(unit, SHELL, Closure([package, self.package]), "/true", programs=programs)
        self.assertEqual(kept, [])
        if "X-Epitaph-Program" not in text:
            return []
        _, _, _, _, steps, *self.required = json.loads(next(programs.iterdir()).read_text())
        return steps

    def batches(self, body, **options):
        """The batches of a script, each with its tables and inputs."""
        found = []

        def search(steps):
            for step in steps:
                if step[0] == "when" and step[1][0][0] == "iptables":
                    found.append(step[1][0][1:])
                else:
                    for part in step[1:]:
                        if isinstance(part, list) and part and isinstance(part[0], list) and part[0]:
                            search([s for s in part if isinstance(s, list) and s and isinstance(s[0], str)])
        search(self.compile(body, **options))
        return found

    def test_statuses(self):
        for lines, expected in (
                (["-N a", "-N a", "-X a", "-X a"], [0, 1, 0, 1]),
                (["-F a", "-F", "-F INPUT", "-X INPUT", "-X"], [1, 0, 0, 0, 0]),
                (["-N INPUT", "-X INPUT"], [1, 1]),
                (["-A a -j DROP", "-N a", "-A a -j DROP", "-X a", "-F a", "-X a"], [1, 0, 0, 4, 0, 0]),
                (["-A INPUT -j a", "-N a", "-A INPUT -j a", "-X a", "-X", "-D INPUT -j a", "-X"],
                 [2, 0, 0, 4, 4, 0, 0]),
                (["-C INPUT -j DROP", "-A INPUT -j DROP", "-C INPUT -j DROP", "-D INPUT -j DROP", "-D INPUT -j DROP"],
                 [1, 0, 0, 0, 1]),
                (["-I INPUT 2 -j DROP", "-I INPUT -j DROP", "-I INPUT 2 -j ACCEPT", "-D INPUT 3", "-D INPUT 2"],
                 [1, 0, 0, 1, 0]),
                (["-P a DROP", "-P INPUT DROP", "-X INPUT", "-P INPUT ACCEPT", "-X INPUT"], [1, 0, 1, 0, 0]),
                # The same rule in other words.
                (["-A INPUT -p tcp -m tcp --dport 22:22 -s 10.0.0.1 -j ACCEPT",
                  "-D INPUT --source 10.0.0.1/32 -p TCP --destination-port 22 -j ACCEPT"], [0, None]),
                (["-A INPUT -p tcp --dport 22 -j ACCEPT", "-C INPUT -p tcp --dport 23 -j ACCEPT",
                  "-C INPUT -p udp --dport 22 -j ACCEPT", "-C INPUT -p tcp --dport 22 -j DROP"], [0, 1, 1, 1]),
                # Values which may not be valid leave the status of a failure open.
                (["-C INPUT -m limit --limit 5 -j DROP", "-A INPUT -m limit --limit 5 -j DROP",
                  "-C INPUT -m limit --limit 6 -j ACCEPT", "-D INPUT -m limit --limit 5 -j DROP"],
                 [FAILED, 0, FAILED, None]),
                # One command makes two rules.
                (["-A INPUT -s 10.0.0.1,10.0.0.2 -j DROP", "-A INPUT -j ACCEPT", "-D INPUT 2"], [0, 0, None]),
                (["-I INPUT -s 10.0.0.1,10.0.0.2 -j DROP"], [None]),
                # iptables knows the policy when it deletes a chain, and only
                # the kernel knows of a rule.
                (["-A INPUT -j DROP", "-X INPUT", "-P INPUT DROP", "-X INPUT", "-F", "-X INPUT", "-X"],
                 [0, 4, 0, 1, 0, 1, 0]),
                # The kernel may have refused what is not there any more.
                (["-A INPUT -p tcp --dport 22 -j ACCEPT", "-F"], [0, None]),
                (["-N a", "-A a -j LOG", "-A INPUT -j a", "-F INPUT"], [0, 0, 0, None]),
                (["-N a", "-N b", "-A a -j b", "-A b -j a"], [0, 0, 0, None])):
            with self.subTest(lines=lines):
                self.assertEqual(follow(*lines), expected)

    def test_unknown_commands(self):
        for line in (
                "-S", "-L INPUT", "-Z", "-E a b", "-R INPUT 1 -j DROP", "-V", "-h", "INPUT", "",
                "-A", "-A INPUT -j", "-P INPUT", "-A INPUT -A INPUT", "-A INPUT -c 1 2", "-A INPUT -v",
                "-A INPUT --modprobe=/bin/true", "-A INPUT -M /bin/true", "-n -A INPUT", "-A INPUT -f",
                "-w 1.5 -N a", "-w x -N a", "-W 5 -N a", "--wait=5 -N a", "-t other -N a", "-t nat -t nat -N a",
                "-6 -N a", "-A INPUT -s host", "-A INPUT ! -j DROP", "-A INPUT ! ! -i lo", "-A INPUT -s ! 10.0.0.1",
                "-A INPUT -m recent --set", "-A INPUT -m hashlimit", "-A INPUT -m quota --quota 1",
                "-A INPUT -m statistic --mode nth", "-A INPUT -m time", "-A INPUT -m bpf", "-A INPUT -m string",
                "-A INPUT -j NFQUEUE", "-A INPUT -j TRACE", "-A INPUT -j AUDIT", "-A INPUT -j SET", "-A INPUT -j OUTPUT",
                "-A INPUT -j LOG --log-uid=1", "-A INPUT --dport 22", "-A INPUT -p 6 --dport 22", "-A INPUT -o lo",
                "-A OUTPUT -i lo", "-t nat -A OUTPUT -j DROP", "-t nat -P OUTPUT DROP", "-P INPUT RETURN",
                "-N accept", "-N comment", "-N a/b", "-N -a", "-N " + "a" * 29, "-A INPUT -ptcp", "-AINPUT",
                "-A INPUT -m comment --comment 'a\nb'", "-A INPUT -m comment --comment " + "a" * 1001,
                "-D INPUT 0", "-I INPUT -1", "-I INPUT x"):
            with self.subTest(line=line):
                self.assertEqual(follow(line), [None])
        self.assertEqual(follow("-4 -N a"), [0])
        self.assertEqual(follow("-4 -N a", family=6), [None])
        self.assertEqual(follow("-A INPUT -s 10.0.0.1 -j DROP", family=6), [None])

    def test_every_option_has_values(self):
        for module, options in {**MATCHES, **TARGETS}.items():
            for option, count in options.items():
                if count not in (0, "a") and option not in ("--src-range", "--dst-range"):
                    self.assertIn(option, VALUES[module], module)
        # The random commands of the guest test use all of them.
        words = {word for seed in range(400) for _, words in Generator(seed).commands(30) for word in words}
        for module, options in {**MATCHES, **TARGETS}.items():
            self.assertLessEqual({module, *options} - {"icmp6", "icmpv6"}, words)
        expected = [status for seed in range(20) for status in statuses(Generator(seed).commands(30))]
        self.assertEqual(set(expected), {"0", "0?", "1", "2", "!"} | set(expected) & {"4"})

    def test_input(self):
        [[created, missing, inputs]] = self.batches(MANY + """
            ip46tables -t mangle -D PREROUTING -j a 2>/dev/null || true
            iptables -N a; iptables -w 5 --table filter -A a -m comment --comment 'x "y" \\ $z' -j DROP
            iptables -t nat -A POSTROUTING -j MASQUERADE
        """)
        self.assertEqual(created, [[4, "filter"], [6, "filter"], [4, "nat"]])
        self.assertEqual(missing, [[4, "mangle"], [6, "mangle"]])
        ports = "-P INPUT ACCEPT\n" + "".join(
            f"-A INPUT -p tcp --dport {port} -j ACCEPT\n" for port in (22, 80, 443))
        first, rest = ports.split("\n", 1)
        self.assertEqual(inputs, [
            [f"{self.bin}/iptables-restore",
             f'*filter\n{first}\n-N a\n{rest}-A a -m comment --comment "x \\"y\\" \\\\ $z" -j DROP\nCOMMIT\n'
             "*nat\n-P POSTROUTING ACCEPT\n-A POSTROUTING -j MASQUERADE\nCOMMIT\n"],
            [f"{self.bin}/ip6tables-restore", f"*filter\n{ports}COMMIT\n"]])
        self.assertEqual(self.required, [dict.fromkeys(
            ("IP6TABLES_LIB_DIR", "IPTABLES_LIB_DIR", "XTABLES_LIBDIR"), False)])

    def test_final_state(self):
        # Of chains and rules which come and go, only the last ones matter.
        [[created, missing, inputs]] = self.batches("""
            iptables -P FORWARD DROP; iptables -P INPUT DROP; iptables -N a; iptables -N b
            iptables -A INPUT -i lo -j a; iptables -A b -j DROP; iptables -F INPUT
            iptables -X a; iptables -N a; iptables -P INPUT ACCEPT
        """)
        self.assertEqual((created, missing), ([[4, "filter"]], []))
        self.assertEqual([text for _, text in inputs], [
            "*filter\n-P FORWARD DROP\n-P INPUT ACCEPT\n-N b\n-N a\n-A b -j DROP\nCOMMIT\n"])

    def test_program(self):
        steps = self.compile(MANY + "iptables -C INPUT -j DROP 2>/dev/null || result=none; tool")
        # What the commands leave behind, or else the commands themselves.
        kind, condition, after, original = steps[0]
        self.assertEqual((kind, condition[0][0], len(condition)), ("when", "iptables", 1))
        self.assertEqual(after, [["set", "port", "443", "ok"], ["set", "@1", "443", "ok"],
                                 ["set", "result", "none", "ok"], ["status", 0]])
        self.assertEqual([step[0] for step in original], ["status", "for", "||"])
        self.assertEqual(steps[1:], [["run", f"{self.bin}/tool", ["tool"]]])

    def test_handwritten(self):
        for name, (expected, body) in HANDWRITTEN.items():
            with self.subTest(name=name):
                found = self.batches(body)
                self.assertEqual(len(found), expected != "none")

    def test_ends(self):
        few = "iptables -A INPUT -i lo -j ACCEPT\n"
        for body, expected in (
                (few, []), (few * 2, []), (few * 3, ["iptables"]),
                # A message is visible.
                (few * 3 + "iptables -N a; iptables -N a || true; iptables -N b", ["iptables"]),
                # The end of the script, too.
                (few * 3 + "iptables -N a; iptables -N a 2>/dev/null; iptables -N b", ["iptables"]),
                # Everything in front of a listing is there when it runs.
                (few * 3 + "iptables-save >out" + "\n" + few * 3, ["iptables"]),
                (few * 3 + "tool\n" + few * 3, ["iptables"]),
                (few * 3 + "tool\n" + few.replace("-A", "-t raw -A").replace("INPUT", "PREROUTING") * 3,
                 ["iptables", "iptables"]),
                ("tool\n" + few * 3, ["iptables"]),
                ("if tool; then\n" + few * 3 + "fi", ["iptables"]),
                ("x=$(tool)\nif [ \"$x\" = y ]; then\n" + few * 3 + "fi", ["iptables"]),
                ("x=$(tool); iptables -N $x\n" + few * 3, []),
                ("tool | { \n" + few * 3 + "}", []),
                ("(" + few * 3 + ")", []),
                ("while tool; do\n" + few * 3 + "done", []),
                (few * 3 + "iptables -N a >/run/out", ["iptables"]),
                ("XTABLES_LIBDIR=/lib " + few + few * 3, []),
                ("export XTABLES_LIBDIR=/lib\n" + few * 3, []),
                ("export LD_PRELOAD=/lib\n" + few * 3, [])):
            with self.subTest(body=body):
                self.assertEqual([Path(inputs[0][0]).name.removesuffix("-restore")
                                  for _, _, inputs in self.batches(body)], expected)

    def test_other_packages(self):
        self.assertEqual(len(self.batches(MANY)), 1)
        self.assertEqual(self.batches(MANY, settings="Environment=XTABLES_LIBDIR=/lib\n"), [])
        self.assertEqual(len(self.batches(MANY, settings="EnvironmentFile=/run/env\n")), 1)
        for key, expected in (("ExecStartPre", 1), ("ExecStartPost", 1), ("ExecReload", 0), ("ExecStop", 0)):
            self.assertEqual(len(self.batches(MANY, key=key)), expected, key)
        with patch.object(unit_scripts, "VERSION", "1.8.12"):
            self.assertEqual(self.batches(MANY), [])
        for name, target in (("iptables-restore", "tool-legacy"), ("iptables", "xtables-legacy-multi")):
            program = self.bin / target
            program.write_bytes(b"\x7fELF")
            program.chmod(0o755)
            link = self.bin / name
            link.unlink()
            link.symlink_to(target)
            self.assertEqual(self.batches(MANY), [], name)
            link.unlink()
            link.symlink_to("xtables-nft-multi")

    def test_large_rule_sets(self):
        def body(count):
            return "".join(f"iptables -A INPUT -s 10.0.{n >> 8}.{n & 255} -j DROP || true\n" for n in range(count))

        [[kind, _, _, original]] = self.compile(body(100))
        self.assertEqual((kind, len(original)), ("when", 100))
        # The batch comes on top of the commands, and here only these have
        # room. How many that takes depends on the length of their path.
        count = 100 * 61000 // len(json.dumps(original, separators=(",", ":")))
        self.assertEqual(len(self.compile(body(count))), count)
        self.assertEqual(self.batches(body(count)), [])


if __name__ == "__main__":
    unittest.main()
