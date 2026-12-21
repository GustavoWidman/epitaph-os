"""Generate iptables commands with every option the compiler knows, some of
them invalid, and scripts which run them."""

import json
from pathlib import Path
import random
import shlex
import sys

from iptables_rules import BUILTIN, FAILED, MATCHES, PROTOCOLS, TARGETS, Ruleset, Unknown, parse


# Valid values of each option of a module, and then invalid ones. Those of
# another family come from ADDRESSES.
PORT = ["22", "80", "1000:2000", "0:1023", "ssh", "1024:"], ["70000", "9:1", "nothing"]
MARK = ["1", "0x10/0xff", "4294967295"], ["-1", "x"]
VALUES = {
    "": {
        "-p": (["tcp", "udp", "all", "47", "esp", "icmp", "ipv6-icmp", "TCP"], ["300", "nothing"]),
        "-i": (["lo", "wire", "wg+", "eth0.5"], ["a-name-that-is-too-long", "a/b"]),
        "-o": (["lo", "wire", "wg+"], ["a-name-that-is-too-long"]),
    },
    "tcp": {
        "--sport": PORT, "--source-port": PORT, "--dport": PORT, "--destination-port": PORT,
        "--tcp-flags": (["SYN,ACK SYN", "ALL NONE", "RST RST"], ["SYN NEW", "OTHER ALL"]),
        "--tcp-option": (["2", "255"], ["0", "256"]),
    },
    "udp": {"--sport": PORT, "--source-port": PORT, "--dport": PORT, "--destination-port": PORT},
    "icmp": {"--icmp-type": (["echo-request", "8", "3/1", "any"], ["other", "300"])},
    "icmpv6": {"--icmpv6-type": (["echo-request", "128", "redirect", "1/2", "139"], ["other", "300"])},
    "addrtype": {
        "--src-type": (["LOCAL", "UNICAST,LOCAL"], ["OTHER"]),
        "--dst-type": (["LOCAL", "MULTICAST", "BROADCAST"], ["OTHER", ""]),
    },
    "comment": {"--comment": (["plain", "two words", 'a "quote"', "back\\slash", "it's $HOME", "é", "#x", "-A", "a" * 255],
                              ["", "b" * 300])},
    "connmark": {"--mark": MARK},
    "conntrack": {
        "--ctstate": (["ESTABLISHED,RELATED", "new", "INVALID", "SNAT,DNAT"], ["OTHER", ""]),
        "--ctproto": (["tcp", "17"], ["nothing"]),
        "--ctstatus": (["NONE", "ASSURED,CONFIRMED"], ["OTHER"]),
        "--ctexpire": (["10", "10:20"], ["x"]),
        "--ctdir": (["ORIGINAL", "REPLY"], ["OTHER"]),
        **{option: (["22", "10:20"], ["70000"])
           for option in ("--ctorigsrcport", "--ctorigdstport", "--ctreplsrcport", "--ctrepldstport")},
    },
    "length": {"--length": (["10", "10:20", ":1500"], ["70000", "x"])},
    "limit": {
        "--limit": (["3/second", "1/m", "5"], ["0/second", "1/year", "99999999/second"]),
        "--limit-burst": (["1", "10000"], ["0", "10001"]),
    },
    "mac": {"--mac-source": (["02:00:00:00:00:01", "2:0:0:0:0:a"], ["02:00", "xx:00:00:00:00:01"])},
    "mark": {"--mark": MARK},
    "multiport": {option: (["22,80", "10:20,22", "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15"], ["22,x", ",".join("1" * 16)])
                  for option in MATCHES["multiport"]},
    "owner": {"--uid-owner": (["root", "0-10", "65534"], ["nobody-here"]), "--gid-owner": (["root", "5"], ["nobody-here"])},
    "pkttype": {"--pkt-type": (["unicast", "broadcast", "multicast"], ["other"])},
    "set": {"--match-set": (["hosts4 src", "hosts4 dst,src"], ["missing src", "hosts4 up"])},
    "state": {"--state": (["NEW", "ESTABLISHED,RELATED", "INVALID"], ["OTHER"])},
    "CONNMARK": {
        "--set-xmark": MARK, "--set-mark": MARK, "--and-mark": MARK, "--or-mark": MARK, "--xor-mark": MARK,
        "--nfmask": (["0xff"], ["x"]), "--ctmask": (["0xff"], ["x"]), "--mask": (["0xff"], ["x"]),
    },
    "DNAT": {"--to-destination": ([], [])},
    "LOG": {
        "--log-level": (["info", "4"], ["8", "other"]),
        "--log-prefix": (["refused connection: ", "x"], ["a prefix with more than the thirty characters"]),
    },
    "MARK": {name: MARK for name in TARGETS["MARK"]},
    "MASQUERADE": {"--to-ports": (["1000-2000", "99"], ["70000", "x"])},
    "REDIRECT": {"--to-ports": (["8080", "1000-2000"], ["70000"])},
    "REJECT": {"--reject-with": (["tcp-reset"], ["other"])},
    "SNAT": {"--to-source": ([], [])},
    "TCPMSS": {"--set-mss": (["1400"], ["70000", "x"])},
}
VALUES["icmp6"] = VALUES["ipv6-icmp"] = VALUES["icmpv6"]
ADDRESSES = {
    4: (["10.0.0.0/8", "192.0.2.1", "10.1.2.3/255.255.0.0", "0.0.0.0/0", "198.51.100.7/32", "10.1.2.3/8",
         "192.0.2.1,192.0.2.2"], ["10.0.0.0/33", "300.1.1.1"]),
    6: (["2001:db8::/32", "::1", "fe80::/10", "::/0", "2001:db8::7/128", "2001:DB8::7", "::1,fe80::1"],
        ["::/129", "1:2"]),
}
RANGES = {
    4: (["192.0.2.1-192.0.2.9", "192.0.2.1"], ["192.0.2.9-192.0.2.1", "x"]),
    6: (["2001:db8::1-2001:db8::9", "::1"], ["x"]),
}
TRANSLATIONS = {
    4: (["192.0.2.1", "192.0.2.1:80", "192.0.2.1-192.0.2.9", "192.0.2.1:1000-2000"], ["x", "192.0.2.1:70000"]),
    6: (["2001:db8::1", "[2001:db8::1]:80", "2001:db8::1-2001:db8::9"], ["x", "[::1]:70000"]),
}
REJECTIONS = {
    4: ["icmp-port-unreachable", "icmp-admin-prohibited", "icmp-host-unreachable"],
    6: ["icmp6-port-unreachable", "icmp6-adm-prohibited", "icmp6-no-route"],
}
OWN = {
    "filter": ["REJECT", "LOG"], "security": ["LOG"], "raw": ["LOG"],
    "nat": ["DNAT", "SNAT", "MASQUERADE", "REDIRECT", "NETMAP", "LOG"], "mangle": ["MARK", "CONNMARK", "TCPMSS", "LOG"],
}
CHAINS = ("nixos-fw", "peers", "LOG-peers", "x.y")


class Generator:
    def __init__(self, seed, invalid=0.02):
        self.rng = random.Random(seed)
        self.invalid = invalid
        self.rules = []

    def pick(self, values):
        good, bad = values
        return self.rng.choice(bad if bad and self.rng.random() < self.invalid else good)

    def option(self, family, module, name, inverted=0.15):
        """An option with a value, after its negation at times."""
        count = {**MATCHES, **TARGETS}.get(module, {}).get(name, 1)
        if count == "a" or name in ("-s", "-d"):
            values = [self.pick(ADDRESSES[family])]
        elif count == 0:
            values = []
        elif name in ("--src-range", "--dst-range"):
            values = [self.pick(RANGES[family])]
        elif name in ("--to-destination", "--to-source"):
            values = [self.pick(TRANSLATIONS[family])]
        elif name == "--reject-with" and self.rng.random() < 0.7:
            values = [self.rng.choice(REJECTIONS[family])]
        else:
            value = self.pick(VALUES[module][name])
            values = value.replace("hosts4", f"hosts{family}").split(" ", 1) if count == 2 else [value]
        inverted = self.rng.random() < inverted and module not in TARGETS and name != "--comment"
        return ["!"] * inverted + [name, *values]

    def options(self, family, module):
        known = list({**MATCHES, **TARGETS}[module])
        chosen = self.rng.sample(known, min(len(known), self.rng.choice((1, 1, 1, 2, 3))))
        if module in ("DNAT", "SNAT") and self.rng.random() < 0.95:
            chosen = [known[0], *(name for name in chosen if name != known[0])]
        if module in ("MARK", "CONNMARK", "multiport", "TCPMSS"):
            chosen = chosen[:1]
        if module in ("LOG", "REJECT", "MASQUERADE", "REDIRECT") and self.rng.random() < 0.4:
            chosen = []
        return [word for name in chosen for word in self.option(family, module, name)]

    def rule(self, family, table, chain):
        rng = self.rng
        words = []
        protocol = None
        if rng.random() < 0.5:
            protocol = rng.choice(("tcp", "tcp", "udp", "icmp" if family == 4 else "ipv6-icmp", self.pick(VALUES[""]["-p"])))
            words += ["!"] * (rng.random() < 0.05) + ["-p", protocol]
            if protocol in PROTOCOLS and rng.random() < 0.7:
                words += ["-m", protocol] * (rng.random() < 0.5) + self.options(family, protocol)
        for name in ("-s", "-d", "-i", "-o"):
            wrong = {"-i": ("OUTPUT", "POSTROUTING"), "-o": ("INPUT", "PREROUTING")}.get(name, ())
            if rng.random() < 0.15 and (chain not in wrong or rng.random() < 0.02):
                words += self.option(family, "", name)
        for module in rng.sample(list(MATCHES), rng.choice((0, 0, 1, 1, 2))):
            allowed = module not in PROTOCOLS and (module != "multiport" or protocol in ("tcp", "udp")) and (
                module != "owner" or chain in ("OUTPUT", "POSTROUTING")) and (
                module != "mac" or chain in ("INPUT", "PREROUTING", "FORWARD")) and (
                module != "rpfilter" or chain == "PREROUTING" and table in ("raw", "mangle"))
            if allowed or rng.random() < self.invalid:
                words += ["-m", module, *self.options(family, module)]
        if rng.random() < 0.95:
            target = rng.choice((*TARGETS["ACCEPT"], "ACCEPT", "RETURN", "ACCEPT" if table == "nat" else "DROP",
                                 *OWN[table], *CHAINS))
            if rng.random() < self.invalid:
                target = rng.choice([*TARGETS, "missing"])
            words += [rng.choice(("-j", "-j", "--jump")) if target not in CHAINS or rng.random() < 0.8 else "-g", target]
            if target in TARGETS:
                words += self.options(family, target) if TARGETS[target] else []
        return words

    def command(self):
        """The version and the arguments of a command."""
        rng = self.rng
        family = rng.choice((4, 4, 6))
        table = rng.choice(("filter", "filter", "filter", "nat", "nat", "mangle", "raw", "security"))
        chain = rng.choice((*BUILTIN[table], *CHAINS))
        kind = rng.random()
        if self.rules and kind < 0.15:
            family, table, chain, rule = rng.choice(self.rules)
            words = [rng.choice(("-D", "-C", "--delete")), chain, *rule]
        elif kind < 0.6:
            rule = self.rule(family, table, chain)
            self.rules.append((family, table, chain, rule))
            words = [rng.choice(("-A", "-A", "-I", "--append")), chain, *rule]
            if words[0] == "-I" and rng.random() < 0.4:
                words.insert(2, rng.choice("123"))
        elif kind < 0.8:
            words = [rng.choice(("-N", "-N", "--new-chain")), rng.choice(CHAINS)]
        elif kind < 0.87:
            words = [rng.choice(("-F", "-X", "--flush"))] + [chain] * (rng.random() < 0.7)
        elif kind < 0.94:
            words = ["-P", rng.choice(BUILTIN[table]), "ACCEPT" if table == "nat" else rng.choice(("ACCEPT", "DROP"))]
        else:
            words = ["-D", chain, rng.choice("123")]
        place = rng.choice((0, len(words)))
        if table != "filter" or rng.random() < 0.2:
            words[place:place] = [rng.choice(("-t", "--table")), table]
        if rng.random() < 0.3:
            words[0:0] = rng.choice((["-w"], ["-w", "5"], ["--wait"]))
        return family, words

    def commands(self, count):
        # Chains come first, since most rules need one.
        first = [(family, ["-t", table, "-N", chain]) for family in (4, 6) for table in ("filter", "nat", "mangle")
                 for chain in self.rng.sample(CHAINS, 3)]
        self.rng.shuffle(first)
        return first[:self.rng.randrange(13)] + [self.command() for _ in range(count)]


def statuses(commands):
    """What the compiler expects of each command, up to one it does not
    know. `!` is some failure. After `0?` fails, nothing more is known."""
    rules = Ruleset()
    for family, words in commands:
        try:
            command = parse(family, words)
            status = rules.run(command)
        except Unknown:
            return
        chains = rules.tables.get((command.family, command.table), {})
        maybe = status == 0 and command.name in ("-A", "-I") and not rules.certain(chains, command.rule)
        yield "!" if status == FAILED else f"{status}{'?' * bool(maybe)}"


def script(rng, commands):
    """Run the commands in different ways, and note which ones failed."""
    lines = ["ip46tables() {", '  iptables -w "$@"', '  ip6tables -w "$@"', "}", "failed="]
    for number, (family, words) in enumerate(commands):
        name = "iptables" if family == 4 else "ip6tables"
        command = f"{name} {shlex.join(words)}"
        if family == 4 and "-w" not in words and rng.random() < 0.15:
            command = f"ip46tables {shlex.join(words)}"
        lines.append(rng.choice((
            f'{command} 2>/dev/null || failed="$failed {number}"',
            f'{command} >/dev/null 2>&1 || failed="$failed {number}"',
            f'if ! {command} 2>/dev/null; then failed="$failed {number}"; fi',
            f"{command} 2>/dev/null || true",
            f"{command} 2>/dev/null || :",
        )) if rng.random() < 0.97 else command)
    return "\n".join([*lines, 'echo "failed:$failed"', ""])


# Whole scripts, and what happens to their batch in the kernel.
HELPERS = 'ip46tables() {\n  iptables -w "$@"\n  ip6tables -w "$@"\n}\n'
MANY = HELPERS + "for port in 22 80 443; do ip46tables -A INPUT -p tcp --dport $port -j ACCEPT; done\n"
HANDWRITTEN = {
    "applied-empty-match": ("applied", MANY + "iptables -A INPUT -m comment --comment 'a \"b\" \\ $c' -j DROP\n"),
    "applied-clean": ("applied", HELPERS + """
        for chain in one two three; do
          ip46tables -F $chain 2>/dev/null || true
          ip46tables -X $chain 2>/dev/null || true
        done
        ip46tables -t mangle -F
        echo clean
    """),
    "applied-flow": ("applied", MANY + """
        if iptables -C INPUT -j DROP 2>/dev/null; then result=found; else result=missing; fi
        ip46tables -N one && ip46tables -A one -j DROP
        ip46tables -N one 2>/dev/null || result="$result again"
        ip46tables -F nothing >/dev/null 2>&1 || true
        iptables -D INPUT 1
        iptables -P FORWARD DROP
        ! iptables -X one 2>/dev/null
        echo "$result"
    """),
    # The kernel only allows this match in PREROUTING.
    "refused-rule": ("refused", MANY + "ip46tables -A INPUT -m rpfilter -j ACCEPT; echo unreachable\n"),
    "refused-second-family": ("refused", MANY + "ip6tables -A INPUT -m rpfilter -j ACCEPT || echo failed\n"),
    "refused-second-table": ("refused", "iptables -t nat -N one\n" + MANY + """
        iptables -t mangle -A FORWARD -m rpfilter -j ACCEPT || iptables -t mangle -P INPUT DROP
        iptables -t nat -A POSTROUTING -j MASQUERADE
    """),
    "refused-value": ("refused", MANY + "iptables -A INPUT -p tcp --dport 70000 -j ACCEPT || echo failed\n"),
    # The first run of commands has a batch, not what follows a command that
    # is not known.
    "applied-listing": ("applied", MANY + MANY + "iptables -S; iptables -Z; iptables -A INPUT -j DROP; iptables -w 1.5 -N one\n"),
    "applied-visible-message": ("applied", MANY + MANY + "iptables -N one; iptables -N one; echo unreachable\n"),
    "applied-end": ("applied", MANY + MANY + "iptables -A OUTPUT -j missing 2>/dev/null; echo unreachable\n"),
    "none-restore": ("none", "iptables-save >/dev/null; printf '*filter\\n-N one\\nCOMMIT\\n' | iptables-restore -w\n"),
    "none-counters": ("none", "iptables -Z; iptables -L -n >/dev/null; iptables -A INPUT -c 1 2 -j ACCEPT; iptables -S -v\n"),
}


def main(output, shell, tools, scripts, seed, count):
    """Write the scripts with their programs for the guest to compare.
    `scripts` has the paths of the start and stop scripts of services."""
    from unit_scripts import Closure, batched, convert, encode
    output = Path(output)
    closure = Closure(tools.split(":"), "/")
    settings = {"Environment": ["PATH=" + ":".join(f"{tool}/bin" for tool in tools.split(":"))], "Type": ["oneshot"]}

    def write(name, expected, parts, commands=()):
        case = output / "scripts" / name
        case.mkdir()
        found = False
        for number, (key, text) in enumerate(parts):
            program = convert(text, shell, closure, settings, key, "", runtime=True)
            result = batched(program, closure, settings) if key == "ExecStart" else program
            found |= result is not program
            (case / f"{number}.sh").write_text(text)
            (case / f"{number}.json").write_text(encode("", 1, result))
        if expected is not None and found != (expected != "none"):
            raise SystemExit(f"{name}: unexpected choice of a batch")
        (case / "expected").write_text((expected or "any") + "\n")
        (case / "commands").write_text("".join(
            f"{'iptables' if family == 4 else 'ip6tables'} {shlex.join(words)}\n" for family, words in commands))
        (case / "statuses").write_text("".join(f"{status}\n" for status in statuses(commands)))
        return found

    (output / "scripts").mkdir(parents=True)
    (output / "path").write_text(settings["Environment"][0].removeprefix("PATH=") + "\n")
    head = f"#! {shell} -e\n"
    for name, (expected, body) in HANDWRITTEN.items():
        write(name, expected, [("ExecStart", head + body)])
    for name, (start, stop) in json.loads(scripts).items():
        start, stop = Path(start).read_text(), Path(stop).read_text()
        write(f"firewall-{name}", "applied", [("ExecStart", start)])
        write(f"firewall-{name}-again", None, [("ExecStart", start), ("ExecStart", start), ("ExecStop", stop)])
    with_batch = 0
    for number in range(int(count)):
        generator = Generator(f"{seed}/{number}")
        commands = generator.commands(generator.rng.randrange(5, 40))
        parts = [("ExecStart", head + script(generator.rng, commands))]
        if number % 4 == 0:
            more = generator.commands(generator.rng.randrange(5, 20))
            parts.append(("ExecStart", head + script(generator.rng, more)))
        with_batch += write(f"random-{number}", None, parts, commands)
    print(f"{with_batch} of {count} random scripts have a batch", file=sys.stderr)
    if with_batch * 2 < int(count):
        raise SystemExit("too few batches")


if __name__ == "__main__":
    main(*sys.argv[1:])
