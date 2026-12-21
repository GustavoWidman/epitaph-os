"""Let a program apply constant iptables commands together.

The compiler follows the commands from empty tables. What the successful ones
do goes to one iptables-restore for each family. The program first makes sure
that the tables are not there, and otherwise runs the commands one by one.
"""

from pathlib import Path

from iptables_rules import BUILTIN, FAILED, Ruleset, Unknown, parse


PROGRAMS = {"iptables": 4, "iptables-nft": 4, "ip6tables": 6, "ip6tables-nft": 6}
# Variables which choose the extensions of iptables.
CONTROLS = {"XTABLES_LIBDIR", "IPTABLES_LIB_DIR", "IP6TABLES_LIB_DIR"}
# The bodies in which a list of steps runs once, like at the top.
BODIES = {"group": 1, "function": 1, "check": 1, "caught": 1, "line": 1, "redirect": 1, "redirect-caught": 1,
          "&&": 2, "||": 2, "when": 3}


class Run:
    """What a list of steps does, if all of it is known."""

    def __init__(self, supported, used):
        self.supported = supported
        self.used = used
        self.rules = Ruleset()
        # The tables which the steps found missing.
        self.missing = {}
        self.restore = {}
        self.commands = 0
        self.variables = {}
        # The outer values of the names which a function declares.
        self.local = None
        self.status = None

    def copy(self):
        other = Run(self.supported, self.used)
        other.rules = self.rules.copy()
        other.missing = self.missing.copy()
        other.restore = self.restore.copy()
        other.commands = self.commands
        other.variables = self.variables.copy()
        other.status = self.status
        return other

    def known(self):
        """The status, unless it is some failure."""
        if self.status in (None, FAILED):
            raise Unknown("status")
        return self.status

    def value(self, word):
        if isinstance(word, str):
            return word
        result = ""
        for part in word:
            if not isinstance(part, str):
                part = self.variables.get(part[0])
                if part is None:
                    raise Unknown("variable")
            result += part
        return result

    def sequence(self, steps, hidden):
        self.status = self.status if steps else 0
        for step in steps:
            self.status = self.step(step, hidden)
        return self.status

    def outcome(self, steps, hidden):
        """The status of steps on which others depend."""
        status = self.sequence(steps, hidden)
        if status is None:
            raise Unknown("status of an earlier command")
        return status

    def step(self, step, hidden):
        """The status of a step. `hidden` tells of standard output and
        error whether nobody reads them."""
        op, *args = step
        if op in ("run", "try", "ignore"):
            status = self.command(*args, hidden=hidden)
            if op == "run" and status:
                raise Unknown("end of the script")
            return 0 if op == "ignore" else status
        if op == "status":
            return args[0]
        if op in ("group", "line"):
            return self.sequence(args[0], hidden)
        if op in ("check", "caught"):
            status = self.outcome(args[0], hidden)
            if status:
                raise Unknown("failure")
            return status
        if op in ("redirect", "redirect-caught"):
            return self.sequence(args[2], self.redirected(args[1], hidden))
        if op == "not":
            return int(self.outcome(args[0], hidden) == 0)
        if op in ("&&", "||"):
            status = self.outcome(args[0], hidden)
            return self.sequence(args[1], hidden) if (status == 0) == (op == "&&") else status
        if op == "when":
            status = self.outcome(args[0], hidden)
            return self.sequence(args[2 if status else 1], hidden)
        if op == "set":
            self.assign(args[0], self.value(args[1]))
            return self.status if args[2] == "last" else 0
        if op == "for" and all(isinstance(item, (str, list)) for item in args[1]):
            status = 0
            for item in [self.value(item) for item in args[1]]:
                self.assign(args[0], item)
                status = self.sequence(args[2], hidden)
            return status
        if op == "function":
            outer, self.local = self.local, {}
            status = self.sequence(args[0], hidden)
            for name, value in self.local.items():
                self.variables.pop(name, None)
                if value is not None:
                    self.variables[name] = value
            self.local = outer
            return status
        if op == "local" and self.local is not None:
            self.local.setdefault(args[0], self.variables.pop(args[0], None))
            if args[1] is not None:
                self.assign(args[0], self.value(args[1]))
            return 0
        if op in ("test", "compare"):
            if len(args) == 2 and args[0] in ("-n", "-z"):
                return int((self.value(args[1]) == "") != (args[0] == "-z"))
            if args[0] in ("=", "==", "!="):
                return int((self.value(args[1]) == self.value(args[2])) == (args[0] == "!="))
        raise Unknown(op)

    def assign(self, name, value):
        self.variables[name] = value

    @staticmethod
    def redirected(redirects, hidden):
        hidden = list(hidden)
        for op, fd, target in redirects:
            if op in (">", ">>") and fd in (1, 2) and target == "/dev/null":
                hidden[fd - 1] = True
            elif op == ">&" and fd in (1, 2) and target in (1, 2):
                hidden[fd - 1] = hidden[target - 1]
            else:
                raise Unknown("redirect")
        return tuple(hidden)

    def command(self, path, argv, redirects=(), *, hidden):
        hidden = self.redirected(redirects, hidden)
        argv = [self.value(word) for word in argv] if isinstance(argv, list) else []
        family = PROGRAMS.get(Path(path).name)
        # The program looks at its name.
        if not family or Path(argv[0]).name != Path(path).name or not self.supported(path):
            raise Unknown("command")
        command = parse(family, argv[1:])
        table = family, command.table
        if table in self.used:
            raise Unknown("table of an earlier command")
        before = len(self.rules.tables)
        status = self.rules.run(command)
        if status and not hidden[1]:
            raise Unknown("message")
        self.commands += 1
        if table in self.rules.tables:
            # Commands of the same family may name different packages.
            if self.restore.setdefault(family, path + "-restore") != path + "-restore":
                raise Unknown("another package")
        if table not in self.rules.tables:
            self.missing[table] = True
        elif len(self.rules.tables) > before:
            self.missing.pop(table, None)
        return status

    def batch(self, steps):
        """Steps which apply the whole run, or else run the original ones."""
        inputs = []
        for family, path in self.restore.items():
            inputs.append([path, "".join(
                "\n".join([f"*{key[1]}", *self.rules.lines(key), "COMMIT\n"])
                for key in self.rules.tables if key[0] == family)])
        tables = [[list(table) for table in part] for part in (self.rules.tables, self.missing)]
        after = [["set", name, value, "ok"] for name, value in self.variables.items()]
        return ["when", [["iptables", *tables, inputs]], [*after, ["status", self.known()]], steps]

    def worth(self):
        # The kernel counts on a chain in each table to tell a filled one.
        return self.commands > len(self.restore) + 1 and all(self.rules.tables.values())


def changes_iptables(steps):
    """Whether the steps name a variable that iptables reads."""
    if isinstance(steps, list):
        return any(map(changes_iptables, steps))
    return isinstance(steps, str) and (steps in CONTROLS or steps.startswith("LD_"))


def tables_of(steps):
    """The tables that commands inside these steps may touch, as far as
    their words tell."""
    for step in steps:
        if step[0] in ("run", "try", "ignore", "exec", "try-exec") and (family := PROGRAMS.get(Path(step[1]).name)):
            try:
                yield family, parse(family, step[2][1:]).table
            except (Unknown, TypeError, AttributeError):
                yield from ((family, table) for table in BUILTIN)
        for part in step[1:]:
            if isinstance(part, list):
                yield from tables_of([child for child in part if isinstance(child, list) and child
                                      and isinstance(child[0], str)])


def batches(steps, supported, used, hidden=(False, False)):
    """The same steps, with a batch in place of each run which is worth it."""
    result = []
    index = 0
    while index < len(steps):
        run, best = Run(supported, used), None
        for end in range(index, len(steps)):
            trial = run.copy()
            try:
                trial.sequence([steps[end]], hidden)
            except Unknown:
                break
            run = trial
            if run.status not in (None, FAILED) and run.worth():
                best = end + 1, run
        if best:
            end, run = best
            result.append(run.batch(steps[index:end]))
            used |= run.rules.tables.keys()
            index = end
            continue
        op, *args = step = steps[index]
        if count := BODIES.get(op):
            inside = hidden
            if op.startswith("redirect"):
                try:
                    inside = Run.redirected(args[1], hidden)
                except Unknown:
                    inside = False, False
            step = [*step[:-count], *(batches(body, supported, used, inside) for body in step[-count:])]
        else:
            used.update(tables_of([step]))
        result.append(step)
        index += 1
    return result
