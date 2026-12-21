"""Follow iptables commands from empty tables, as version 1.8.13 of its
nf_tables variant runs them.

A command which this does not understand completely raises Unknown. One which
fails here is sure to fail. One which succeeds here can still fail in the
kernel, which has the last word on it.
"""

from ipaddress import ip_network
import re
from typing import NamedTuple


VERSION = "1.8.13"
# A command fails, but not with a status known here.
FAILED = -1

INPUT, FORWARD, OUTPUT = "INPUT", "FORWARD", "OUTPUT"
PREROUTING, POSTROUTING = "PREROUTING", "POSTROUTING"
BUILTIN = {
    "filter": (INPUT, FORWARD, OUTPUT),
    "security": (INPUT, FORWARD, OUTPUT),
    "nat": (PREROUTING, INPUT, POSTROUTING, OUTPUT),
    "mangle": (PREROUTING, INPUT, FORWARD, OUTPUT, POSTROUTING),
    "raw": (PREROUTING, OUTPUT),
}

COMMANDS = {
    "--append": "-A", "--delete": "-D", "--check": "-C", "--insert": "-I", "--flush": "-F",
    "--new-chain": "-N", "--delete-chain": "-X", "--policy": "-P",
}
SHORT = {
    "--source": "-s", "--src": "-s", "--destination": "-d", "--dst": "-d", "--protocol": "-p",
    "--in-interface": "-i", "--out-interface": "-o", "--jump": "-j", "--goto": "-g",
    "--match": "-m", "--table": "-t", "--wait": "-w",
}

# The number of arguments of each option, or "a" for a numeric address. A
# name in its place would need a name server.
PORTS = {"--sport": 1, "--source-port": 1, "--dport": 1, "--destination-port": 1}
PROTOCOLS = {
    "tcp": {**PORTS, "--syn": 0, "--tcp-flags": 2, "--tcp-option": 1},
    "udp": PORTS,
    "icmp": {"--icmp-type": 1},
    "icmpv6": {"--icmpv6-type": 1},
}
PROTOCOLS["icmp6"] = PROTOCOLS["ipv6-icmp"] = PROTOCOLS["icmpv6"]
MATCHES = {
    **PROTOCOLS,
    "addrtype": {"--src-type": 1, "--dst-type": 1, "--limit-iface-in": 0, "--limit-iface-out": 0},
    "comment": {"--comment": 1},
    "connmark": {"--mark": 1},
    "conntrack": {
        "--ctstate": 1, "--ctproto": 1, "--ctstatus": 1, "--ctexpire": 1, "--ctdir": 1,
        "--ctorigsrc": "a", "--ctorigdst": "a", "--ctreplsrc": "a", "--ctrepldst": "a",
        "--ctorigsrcport": 1, "--ctorigdstport": 1, "--ctreplsrcport": 1, "--ctrepldstport": 1,
    },
    "iprange": {"--src-range": 1, "--dst-range": 1},
    "length": {"--length": 1},
    "limit": {"--limit": 1, "--limit-burst": 1},
    "mac": {"--mac-source": 1},
    "mark": {"--mark": 1},
    "multiport": {
        "--sports": 1, "--source-ports": 1, "--dports": 1, "--destination-ports": 1, "--ports": 1,
    },
    "owner": {"--uid-owner": 1, "--gid-owner": 1, "--socket-exists": 0},
    "pkttype": {"--pkt-type": 1},
    "rpfilter": {"--loose": 0, "--validmark": 0, "--accept-local": 0, "--invert": 0},
    "set": {"--match-set": 2},
    "state": {"--state": 1},
}
MARKS = {"--set-xmark": 1, "--set-mark": 1, "--and-mark": 1, "--or-mark": 1, "--xor-mark": 1}
STANDARD = ("ACCEPT", "DROP", "RETURN")
TARGETS = {
    **{name: {} for name in STANDARD},
    "CONNMARK": {**MARKS, "--save-mark": 0, "--restore-mark": 0, "--nfmask": 1, "--ctmask": 1, "--mask": 1},
    "DNAT": {"--to-destination": 1, "--random": 0, "--persistent": 0},
    "LOG": {
        "--log-level": 1, "--log-prefix": 1, "--log-tcp-sequence": 0, "--log-tcp-options": 0,
        "--log-ip-options": 0, "--log-uid": 0,
    },
    "MARK": MARKS,
    "MASQUERADE": {"--to-ports": 1, "--random": 0, "--random-fully": 0},
    "NETMAP": {"--to": "a"},
    "REDIRECT": {"--to-ports": 1, "--random": 0},
    "REJECT": {"--reject-with": 1},
    "SNAT": {"--to-source": 1, "--random": 0, "--random-fully": 0, "--persistent": 0},
    "TCPMSS": {"--set-mss": 1, "--clamp-mss-to-pmtu": 0},
}

# A chain cannot have the name of a target. iptables looks for a library
# with that name, which it also finds for a match.
EXTENSIONS = frozenset("""
    accept addrtype ah arpreply audit bpf cgroup checksum classify cluster clusterip comment connbytes
    connlabel connlimit connmark connsecmark conntrack continue cpu ct dccp devgroup dnat dnpt drop
    dscp dst ecn error esp eui64 frag hashlimit hbh helper hl hmark icmp icmp6 icmpv6 idletimer
    ipcomp iprange ipv6header ipvs led length limit log mac mangle mark masquerade mh multiport nat netmap
    nfacct nflog nfqueue notrack osf owner physdev pkttype policy queue quota rateest realm recent
    redirect reject return rpfilter rt sctp secmark set snat snpt socket srh standard state
    statistic string synproxy tcp tcpmss tcpoptstrip tee time tos tproxy trace ttl u32 udp ulog
""".split())

STATES = {"INVALID", "NEW", "ESTABLISHED", "RELATED", "UNTRACKED", "SNAT", "DNAT"}


class Unknown(Exception):
    """The effect or the status of a command is not known."""


class Rule(NamedTuple):
    """`key` tells simple rules apart, whose values iptables is sure to
    accept. It is None for others. The kernel accepts a `certain` rule in
    each chain."""

    args: tuple
    target: str | None = None
    key: tuple | None = None
    certain: bool = False

    def one(self):
        """Whether this is one rule for the kernel. A list of addresses
        makes one for each of them."""
        return not any(option in ("-s", "-d") and "," in value for option, value in zip(self.args, self.args[1:]))

    def same(self, other):
        if self.key and self.args == other.args:
            return True
        if self.target != other.target or self.key and other.key and self.key != other.key:
            return False
        raise Unknown("rules which may be the same")


class Command(NamedTuple):
    family: int
    table: str
    name: str
    chain: str | None
    number: int | None
    policy: str | None
    rule: Rule


def valid_chain(name):
    return re.fullmatch(r"\w[\w.:+-]{0,27}", name, re.ASCII) and name.lower() not in EXTENSIONS


def address(family, value):
    if family == 4:
        return re.fullmatch(r"[0-9./,]+", value)
    return ":" in value and re.fullmatch(r"[0-9a-fA-F:./,]+", value)


def network(family, value):
    try:
        network = ip_network(value, strict=False)
    except ValueError:
        return None
    return str(network) if network.version == family and "." not in value.partition("/")[2] else None


def ports(value):
    if not re.fullmatch(r"\d{1,5}(:\d{1,5})?", value, re.ASCII):
        return None
    first, _, last = value.partition(":")
    first, last = int(first), int(last or first)
    # All of them are the same as none in particular.
    return (first, last) if first <= last <= 65535 and last - first < 65535 else None


def states(value):
    names = value.upper().split(",")
    return tuple(sorted(set(names))) if set(names) <= STATES else None


def simple(family, options):
    """The meaning of a rule made of common options with valid values, in
    an order of its own. None for any other rule."""
    key = {}
    matches = set()
    protocol = None
    for name, values, inverted, module in options:
        value = values[0] if values else ""
        if name == "-m":
            # The options of a match tell enough about it.
            if value in matches or value not in ("comment", "conntrack", "state") and value != protocol:
                return None
            matches.add(value)
            continue
        if name == "-p" and not inverted and value.lower() in ("tcp", "udp"):
            result = protocol = value.lower()
        elif name in ("-s", "-d"):
            result = network(family, value)
            if result and result.endswith("/0"):
                return None
        elif name in ("-i", "-o") and re.fullmatch(r"[\w.-]{1,15}", value, re.ASCII):
            result = value
        elif name in PORTS and module == protocol:
            name = {"--source-port": "--sport", "--destination-port": "--dport"}.get(name, name)
            result = ports(value)
        elif name in ("--state", "--ctstate"):
            name = "--state"
            result = states(value)
        elif name == "--comment" and not inverted and 0 < len(value.encode()) < 200:
            result = value
        elif name in ("-j", "-g"):
            result = value
        else:
            return None
        if result is None or name in key:
            return None
        key[name] = result, inverted
    if ("comment" in matches) != ("--comment" in key) or len(matches & {"conntrack", "state"}) != ("--state" in key):
        return None
    return tuple(sorted(key.items()))


def parse(family, words):
    """Take a command line apart like getopt does for iptables."""
    words = list(words)
    table = name = chain = number = policy = target = None
    args, rest, options = [], [], []
    available = {}
    protocol = None
    inverted = False

    def positional():
        return bool(words) and words[0][:1] not in ("-", "!")

    while words:
        word = words.pop(0)
        if word == "!":
            if inverted:
                raise Unknown("repeated !")
            inverted = True
            args.append(word)
            rest.append(word)
            continue
        long, equals, value = word.partition("=")
        if equals and long.startswith("--"):
            word = long
            words.insert(0, value)
        word = SHORT.get(word, word)
        option = COMMANDS.get(word, word)
        if option in COMMANDS.values():
            if name or inverted or equals:
                raise Unknown("several commands")
            name = option
            taken = [word]
            if name not in ("-F", "-X") or positional():
                if not words:
                    raise Unknown("missing chain")
                chain = words.pop(0)
                taken.append(chain)
            if name in ("-I", "-D") and positional():
                number = words.pop(0)
                if not re.fullmatch("[1-9][0-9]{0,5}", number, re.ASCII):
                    raise Unknown("unusual rule number")
                taken.append(number)
                number = int(number)
            if name == "-P":
                if not positional():
                    raise Unknown("missing policy")
                policy = words.pop(0)
                taken.append(policy)
            args.extend(taken)
            continue
        if word == "-w":
            if inverted or equals:
                raise Unknown("unusual wait")
            if positional() and not re.fullmatch("[0-9]{1,9}", words.pop(0), re.ASCII):
                raise Unknown("unusual wait")
            continue
        if word == "-t":
            if table or inverted or not words:
                raise Unknown("unusual table")
            table = words.pop(0)
            continue
        if word in ("-4", "-6"):
            if inverted or word != f"-{family}":
                raise Unknown("other family")
            args.append(word)
            continue
        module = None
        if word in ("-s", "-d"):
            count = "a"
        elif word in ("-p", "-i", "-o", "-j", "-g", "-m"):
            count = 1
        elif word in available:
            module, count = available[word]
        elif protocol in PROTOCOLS and word in PROTOCOLS[protocol]:
            module, count = protocol, PROTOCOLS[protocol][word]
        else:
            raise Unknown(f"option {word}")
        size = 1 if count == "a" else count
        if len(words) < size or equals and size != 1:
            raise Unknown("missing value")
        values = [words.pop(0) for _ in range(size)]
        if count == "a" and not address(family, values[0]):
            raise Unknown("name of a host")
        if not equals and any(value == "!" for value in values):
            raise Unknown("inverted value")
        if word in ("-j", "-g"):
            if target:
                raise Unknown("several targets")
            target = values[0]
            if target in TARGETS and word == "-j":
                available.update({key: (target, n) for key, n in TARGETS[target].items()})
            elif not valid_chain(target):
                raise Unknown(f"target {target}")
        elif word == "-m":
            if values[0] not in MATCHES or inverted:
                raise Unknown(f"match {values[0]}")
            available.update({key: (values[0], n) for key, n in MATCHES[values[0]].items()})
        elif word == "-p":
            protocol = values[0].lower()
        if inverted and word in ("-j", "-g"):
            raise Unknown("inverted target")
        options.append((word, values, inverted, module))
        args.extend([word, *values])
        rest.extend([word, *values])
        inverted = False
    table = table or "filter"
    if inverted or not name or table not in BUILTIN:
        raise Unknown("incomplete command")
    if options and (name not in ("-A", "-D", "-C", "-I") or name == "-D" and number):
        raise Unknown("option without a rule")
    if name in ("-A", "-I", "-D", "-C"):
        # Which of these are allowed depends only on the name.
        forbidden = {INPUT: "-o", PREROUTING: "-o", OUTPUT: "-i", POSTROUTING: "-i"}.get(chain)
        if any(option[0] == forbidden for option in options) or table == "nat" and target == "DROP":
            raise Unknown("invalid rule")
    if chain is not None and not valid_chain(chain):
        raise Unknown("unusual chain name")
    if any(len(word.encode()) > 1000 or re.search(r"[\0-\x1f\x7f]", word) for word in args) or sum(
            2 * len(word.encode()) + 3 for word in args) > 8000:
        raise Unknown("unusual argument")
    key = simple(family, options)
    # Any other option takes an extension.
    certain = key is not None and (target in (None, *STANDARD) or target not in TARGETS) and all(
        option[0] in ("-s", "-d", "-i", "-o", "-p", "-j", "-g") for option in options)
    rule = Rule(tuple(rest), target, key, certain)
    return Command(family, table, name, chain, number, policy, rule)


def quote(word):
    """A word of the input of iptables-restore."""
    if re.fullmatch(r"[\w./:,+=!-]+", word, re.ASCII):
        return word
    return '"' + word.replace("\\", "\\\\").replace('"', '\\"') + '"'


class Ruleset:
    """The tables in the order of their creation. Each maps its chains to
    their rules, and built-in ones have a policy besides."""

    def __init__(self, tables=None, policies=None):
        self.tables = tables or {}
        self.policies = policies or {}

    def copy(self):
        return Ruleset({key: dict(chains) for key, chains in self.tables.items()}, dict(self.policies))

    def run(self, command):
        """Apply a command. Returns its status."""
        key = command.family, command.table
        chains = self.tables.get(key, {})
        if command.number and not all(rule.one() for rule in chains.get(command.chain, ())):
            raise Unknown("number of a rule")
        name, chain = command.name, command.chain
        builtin = chain in BUILTIN[command.table]
        if name in ("-A", "-I", "-D", "-C") and command.number is None or name == "-I":
            return self.rule(command, key, chains, builtin)
        if name == "-N":
            if builtin or chain in chains:
                return 1
            self.table(key)[chain] = ()
        elif name == "-P":
            if command.policy not in ("ACCEPT", "DROP") or command.policy == "DROP" and command.table == "nat":
                raise Unknown("invalid policy")
            if not builtin:
                return 1
            self.table(key).setdefault(chain, ())
            self.policies[*key, chain] = command.policy
        elif name == "-F" and chain:
            if not builtin and chain not in chains:
                return 1
            self.remove(chains, chains.get(chain, ()))
            self.table(key)[chain] = ()
        elif name == "-F":
            for rules in chains.values():
                self.remove(chains, rules)
            for chain in chains:
                chains[chain] = ()
        elif name == "-X":
            if chain and chain not in chains:
                return 1
            used = {rule.target for rules in chains.values() for rule in rules}
            own = BUILTIN[command.table]
            busy = [name for name in ([chain] if chain else chains) if chains[name] or (
                self.policies.get((*key, name)) == "DROP" if name in own else name in used)]
            # iptables knows the policy of the one chain, but not its rules.
            if chain and builtin and busy:
                return 1 if self.policies.get((*key, chain)) == "DROP" else 4
            # The kernel refuses these and undoes the whole command.
            if any(name not in own for name in busy):
                return 4
            for name in [chain] if chain else list(chains):
                if name not in busy:
                    del chains[name]
                    self.policies.pop((*key, name), None)
        else:
            if chain not in chains or command.number > len(chains[chain]):
                return 1
            rules = list(chains[chain])
            self.remove(chains, [rules.pop(command.number - 1)])
            chains[chain] = tuple(rules)
        return 0

    def rule(self, command, key, chains, builtin):
        rule, chain = command.rule, command.chain
        target = rule.target
        sure = rule.key is not None
        if target is not None and target not in TARGETS and target not in chains:
            if target in BUILTIN[command.table]:
                raise Unknown("jump to a built-in chain")
            return 2 if sure else FAILED
        if target in BUILTIN[command.table]:
            raise Unknown("jump to a built-in chain")
        creates = command.name in ("-A", "-I")
        if chain not in chains and not (creates and builtin):
            return 1 if sure else FAILED
        rules = chains.get(chain, ())
        if not creates:
            index = next((i for i, other in enumerate(rules) if rule.same(other)), None)
            if index is None:
                return 1 if sure else FAILED
            if command.name == "-D":
                self.remove(chains, [rule])
                chains[chain] = rules[:index] + rules[index + 1:]
            return 0
        if command.name == "-A":
            rules += (rule,)
        else:
            if not rule.one():
                raise Unknown("order of several rules")
            index = (command.number or 1) - 1
            if index > len(rules):
                return 1 if sure else FAILED
            rules = rules[:index] + (rule,) + rules[index:]
        if target in chains and chain in self.reached(chains, target):
            raise Unknown("loop of chains")
        self.table(key)[chain] = rules
        return 0

    def table(self, key):
        return self.tables.setdefault(key, {})

    @staticmethod
    def reached(chains, start):
        """The chains to which rules from `start` on jump."""
        seen, todo = {start}, [start]
        while todo:
            for rule in chains.get(todo.pop(), ()):
                if rule.target in chains and rule.target not in seen:
                    seen.add(rule.target)
                    todo.append(rule.target)
        return seen

    def remove(self, chains, rules):
        """The kernel checks a rule when it commits. Together with its
        removal it would never see one that it refuses on its own."""
        if any(not self.certain(chains, rule) for rule in rules):
            raise Unknown("removal of a rule which may be invalid")

    def certain(self, chains, rule):
        """Whether the kernel accepts a rule and all to which it leads."""
        jumps = self.reached(chains, rule.target) if rule.target in chains else ()
        # It refuses a jump below too many others.
        return len(jumps) < 8 and rule.certain and all(other.certain for name in jumps for other in chains[name])

    def lines(self, key):
        """The input of iptables-restore which makes the chains of a table,
        with their rules, in the same order."""
        chains = self.tables[key]
        for name in chains:
            builtin = name in BUILTIN[key[1]]
            yield f"-P {name} {self.policies.get((*key, name), 'ACCEPT')}" if builtin else f"-N {name}"
        for name, rules in chains.items():
            for rule in rules:
                yield " ".join(["-A", name, *map(quote, rule.args)])
