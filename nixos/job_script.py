"""Partially evaluate a makeJobScript wrapper to runs and file tests."""

from dataclasses import dataclass, field
import json
import re

from snippets import literal, parse_bash


class Keep(Exception):
    """The original script is needed."""


@dataclass
class Run:
    argv: list[str]
    line: int
    replace: bool = False
    ignore_failure: bool = False
    assigned: frozenset[str] = frozenset()
    redirects: list = field(default_factory=list)


@dataclass
class Predicate:
    op: str
    path: str
    negate: bool


@dataclass
class Branch:
    test: Predicate
    yes: list
    no: list


KEYWORDS = set("""
    if then elif else fi case esac for select while until do done in function time coproc
""".split())
BUILTINS = set("""
    . : [ alias bg bind break builtin caller cd command compgen complete compopt
    continue declare dirs disown echo enable eval exec exit export false fc fg
    getopts hash help history jobs kill let local logout mapfile popd printf pushd
    pwd read readarray readonly return set shift shopt source suspend test times
    trap true type typeset ulimit umask unalias unset wait
""".split())


# Imported startup files, options and lookup rules can affect even a
# literal command. POSIX_PEDANTIC is Bash's other spelling for POSIX mode.
SHELL_CONTROLS = set("""
    BASH_ENV ENV BASHOPTS SHELLOPTS BASH_COMPAT BASH_XTRACEFD POSIXLY_CORRECT
    POSIX_PEDANTIC EXECIGNORE CDPATH BASH_LOADABLES_PATH GLOBIGNORE GLOBSORT
""".split())


# Bash may synthesize these, give them special assignment semantics, or
# change them between commands, even if the unit supplied an initial value.
SPECIAL = set("""
    _ BASHPID BASH DIRSTACK EPOCHREALTIME EPOCHSECONDS EUID FUNCNAME
    GROUPS HISTCMD HOSTNAME HOSTTYPE IFS LINENO MACHTYPE OLDPWD OPTARG OPTIND
    OSTYPE PIPESTATUS PPID PWD RANDOM SECONDS SHLVL SRANDOM UID
    COMP_WORDBREAKS HISTFILE OPTERR PS1 PS2 PS4 MONOSECONDS LINES COLUMNS
    BASH_ALIASES BASH_ARGC BASH_ARGV BASH_ARGV0 BASH_CMDS BASH_COMMAND
    BASH_EXECUTION_STRING BASH_LINENO BASH_MONOSECONDS BASH_REMATCH BASH_SOURCE
    BASH_SUBSHELL BASH_TRAPSIG BASH_VERSINFO BASH_VERSION
""".split()) | SHELL_CONTROLS


# Reassigning an imported variable also changes what child programs inherit.
# These can be exported without appearing in the unit's Environment=.
INHERITED = set("""
    PATH HOME USER LOGNAME SHELL LANG TERM TZ INVOCATION_ID SYSTEMD_EXEC_PID
    JOURNAL_STREAM CREDENTIALS_DIRECTORY SERVICE_RESULT EXIT_CODE EXIT_STATUS
    MANAGERPID MAINPID PIDFILE NOTIFY_SOCKET REMOTE_ADDR REMOTE_PORT LOG_NAMESPACE
    LISTEN_PID LISTEN_FDS LISTEN_FDNAMES LISTEN_PIDFDID WATCHDOG_PID WATCHDOG_USEC
""".split())


# shfmt omits zero-valued fields. A new field may represent a shell
# operation, so never mistake an unfamiliar spelling for an absent one.
FIELDS = {
    "File": "Name Stmts Last",
    "FuncDecl": "Position RsrvWord Parens Name Body",
    "Block": "Lbrace Rbrace Stmts Last",
    "Subshell": "Lparen Rparen Stmts Last",
    "ForClause": "ForPos DoPos DonePos Select Braces Loop Do DoLast",
    "WordIter": "Name InPos Items",
    "ArrayElem": "Index Value Comments",
    "ArithmCmd": "Left Right Unsigned X",
    "BinaryArithm": "OpPos Op X Y",
    "Stmt": "Comments Cmd Position Semicolon Negated Background Coprocess Redirs",
    "Redirect": "OpPos ClosePos Op N Word Hdoc",
    "CallExpr": "Assigns Args",
    "Assign": "Append Naked Name Index Value Array",
    "ArrayExpr": "Lparen Rparen Elems Last",
    "Word": "Parts",
    "Lit": "ValuePos ValueEnd Value",
    "SglQuoted": "Left Right Dollar Value",
    "DblQuoted": "Left Right Dollar Parts",
    "ParamExp": "Dollar Rbrace Short Param Excl Length Index Slice Repl Names Exp",
    "CmdSubst": "Left Right Stmts Last Backquotes TempFile ReplyVar",
    "WhileClause": "WhilePos DoPos DonePos Until Cond CondLast Do DoLast",
    "IfClause": "Position ThenPos FiPos Cond CondLast Then ThenLast Else Last",
    "BinaryCmd": "OpPos Op X Y",
    "DeclClause": "Variant Args",
    "TestClause": "Left Right X",
    "BinaryTest": "OpPos Op X Y",
    "UnaryTest": "OpPos Op X",
    "ParenTest": "Lparen Rparen X",
    "ProcSubst": "OpPos Rparen Op Stmts Last",
}

# Only interface-typed children carry a Type tag. For concrete fields
# the parent tells us which node to expect, including in nested clauses.
CHILD_TYPES = {
    "File": {"Stmts": "Stmt"},
    "FuncDecl": {"Name": "Lit", "Body": "Stmt"},
    "Block": {"Stmts": "Stmt"},
    "Subshell": {"Stmts": "Stmt"},
    "ProcSubst": {"Stmts": "Stmt"},
    "ForClause": {"Do": "Stmt"},
    "WordIter": {"Name": "Lit", "Items": "Word"},
    "ArrayExpr": {"Elems": "ArrayElem"},
    "ArrayElem": {"Value": "Word"},
    "Stmt": {"Redirs": "Redirect"},
    "Redirect": {"N": "Lit", "Word": "Word", "Hdoc": "Word"},
    "CallExpr": {"Assigns": "Assign", "Args": "Word"},
    "Assign": {"Name": "Lit", "Value": "Word", "Array": "ArrayExpr"},
    "DeclClause": {"Variant": "Lit", "Args": "Assign"},
    "ParamExp": {"Param": "Lit"},
    "CmdSubst": {"Stmts": "Stmt"},
    "WhileClause": {"Cond": "Stmt", "Do": "Stmt"},
    "IfClause": {"Cond": "Stmt", "Then": "Stmt", "Else": "IfClause"},
    "BinaryCmd": {"X": "Stmt", "Y": "Stmt"},
}


def validate(node, expected=None):
    kind = node.get("Type", expected)
    if not kind:
        raise Keep("missing shfmt node type")
    if expected and kind != expected:
        raise Keep(f"expected shfmt {expected}")
    if kind not in FIELDS:
        # Unsupported commands and expansions have their own diagnostics
        # when evaluated. They may also be in an untaken branch.
        return
    extra = node.keys() - {"Type", "Pos", "End"} - set(FIELDS[kind].split())
    if extra:
        line = node["Pos"]["Line"]
        raise Keep(f"unknown shfmt {kind} field {min(extra)} at line {line}")
    for field, value in node.items():
        child = CHILD_TYPES.get(kind, {}).get(field)
        if child or field in ("Cmd", "Parts", "X", "Y", "Index", "Loop"):
            for item in value if isinstance(value, list) else [value]:
                validate(item, child)


def simple(stmt, allow_redirects=False):
    if stmt.get("Redirs") and not (allow_redirects and stmt.get("Cmd", {}).get("Type") == "CallExpr"):
        raise Keep("redirection")
    if stmt.get("Background") or stmt.get("Coprocess"):
        raise Keep("pipeline or control operator")
    if stmt.get("Negated"):
        raise Keep("negation")
    return stmt.get("Cmd", {})


def literals(stmt):
    cmd = simple(stmt)
    if cmd.get("Type") == "CallExpr" and not cmd.get("Assigns"):
        return [literal(arg) for arg in cmd.get("Args", [])]
    return []


def header(stmts):
    """Consume the generated prologue, including the strict PATH re-export."""
    if stmts and literals(stmts[0]) == ["set", "-e"]:
        return 1, {"errexit"}
    options = ("errexit", "nounset", "pipefail")
    if len(stmts) >= 4 and all(literals(stmts[i]) == ["set", "-o", name]
                               for i, name in enumerate(options)):
        export = simple(stmts[3])
        args = export.get("Args", [])
        if (export.get("Type") == "DeclClause" and export["Variant"]["Value"] == "export"
                and len(args) == 1 and args[0].get("Name", {}).get("Value") == "PATH"
                and not any(k in args[0] for k in ("Index", "Append", "Array"))):
            parts = args[0].get("Value", {}).get("Parts", [])
            if len(parts) == 1 and parts[0]["Type"] == "DblQuoted" and not parts[0].get("Dollar"):
                parts = parts[0].get("Parts", [])
                if len(parts) == 1 and parameter(parts[0]) == "PATH":
                    return 4, set(options)
    raise Keep("unrecognized makeJobScript header")


def parameter(part, *allowed):
    if part["Type"] == "ParamExp" and part.keys() <= {
            "Type", "Pos", "End", "Dollar", "Rbrace", "Short", "Param", *allowed}:
        return part["Param"]["Value"]


def statements(text):
    """Parse a whole file."""
    if len(text) > 256 * 1024:
        raise Keep("oversized script at line 1")
    if "\0" in text or "\r" in text:
        raise Keep("control character")
    if text.endswith("\\\n"):
        raise Keep(f"backslash at line {text.count(chr(10))}")
    return syntax(text)


def parse(text, shell):
    if text.startswith(f"#! {shell} -e\n"):
        return statements(text), {"errexit"}
    if not text.startswith(f"#!{shell}\n"):
        raise Keep("unrecognized makeJobScript header")
    stmts = statements(text)
    start, options = header(stmts)
    # The generated prologue ends with a blank line. Also accept a
    # semicolon or intervening comments as an explicit boundary.
    last = stmts[start - 1]
    if (len(stmts) > start and "Semicolon" not in last
            and stmts[start]["Pos"]["Line"] <= last["End"]["Line"] + 1):
        raise Keep("unrecognized makeJobScript header")
    return stmts[start:], options


def syntax(text):
    try:
        result = parse_bash(text)
    except OSError:
        raise Keep("shfmt unavailable")
    if result.returncode:
        error = result.stderr
        line = error.partition(":")[0]
        reason = "Bash syntax outside the parser"
        if "closing quote" in error:
            reason = ("expansion or escape in double quotes" if 'quote `"`' in error
                      else "unterminated quote")
        raise Keep(f"{reason} at line {line}" if line.isdigit() else reason)
    tree = json.loads(result.stdout)
    validate(tree, "File")
    return tree.get("Stmts", [])


def beginning(word):
    """The literal text a word starts with."""
    for part in word.get("Parts", []):
        if part["Type"] == "DblQuoted":
            return beginning(part)
        return part["Value"] if part["Type"] in ("Lit", "SglQuoted") else ""
    return ""


def join(parts):
    """Keep literals compact. A one-element list denotes a variable reference."""
    result = []
    size = 0
    for word in parts:
        for part in [word] if isinstance(word, str) else word:
            if isinstance(part, list) and part[0].startswith("%"):
                raise Keep("list in scalar expansion")
            size += len(part.encode()) if isinstance(part, str) else 1
            if size > 128 * 1024 or len(result) >= 8192:
                raise Keep("oversized expansion")
            result.append(part)
    if all(isinstance(part, str) for part in result):
        return "".join(result)
    return [part for part in result if part]


def echo(args):
    """Fold representable, locale-independent output. Otherwise the child
    receives the original words, so NUL and non-UTF-8 bytes stay intact."""
    if any(not isinstance(arg, str) for arg in args):
        return args
    newline, escapes = True, False
    index = 0
    for arg in args:
        if not re.fullmatch("-[neE]+", arg):
            break
        for flag in arg[1:]:
            if flag == "n":
                newline = False
            else:
                escapes = flag == "e"
        index += 1
    text = " ".join(args[index:]) + ("\n" if newline else "")
    if not escapes:
        return text
    simple = dict(zip("abeEfnrtv\\", "\a\b\x1b\x1b\f\n\r\t\v\\"))
    output = bytearray()
    start = 0
    for match in re.finditer(r"\\(0[0-7]{0,3}|x[\da-fA-F]{1,2}|u[\da-fA-F]{1,4}|"
                             r"U[\da-fA-F]{1,8}|[abeEfnrtvc\\])", text, re.ASCII):
        output.extend(text[start:match.start()].encode())
        start = match.end()
        escape = match[1]
        if escape == "c":
            break
        if escape in simple:
            output.extend(simple[escape].encode())
        elif escape[0] == "0":
            output.append(int(escape, 8) & 255)
        else:
            value = int(escape[1:], 16)
            if escape[0] in "uU" and value > 127:
                return args
            output.append(value)
    else:
        output.extend(text[start:].encode())
    if 0 in output:
        return args
    try:
        return output.decode()
    except UnicodeDecodeError:
        return args


class Evaluator:
    def __init__(self, environment, coreutils, options, runtime):
        self.runtime = runtime
        self.depth = 0
        self.environment = environment
        self.coreutils = coreutils
        self.options = options
        self.variables = {}
        self.empty_arrays = set()
        self.program = []

    def expand(self, part, quoted):
        if part["Type"] == "CmdSubst":
            return self.substitution(part)
        index = part.get("Index", {})
        if (part.get("Length") and index.get("Type") == "Word" and literal(index) in ("@", "*")
                and parameter(part, "Index", "Length") in self.empty_arrays):
            return "0"
        name = parameter(part)
        if name and re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", name):
            if name in self.variables:
                return self.variables[name]
            if name not in SPECIAL and not name.startswith("BASH_") and name not in self.empty_arrays:
                value = self.environment(name)
                if value is not None:
                    return value
        if part["Type"] != "ParamExp":
            raise Keep("unsupported expansion " + part["Type"])
        raise Keep("expansion or escape in double quotes" if quoted else "parameter expansion")

    def substitution(self, part):
        stmts = part.get("Stmts", [])
        if len(stmts) != 1 or any(part.get(k) for k in ("Backquotes", "TempFile", "ReplyVar")):
            raise Keep("command substitution")
        cmd = simple(stmts[0])
        args = cmd.get("Args", [])
        if cmd.get("Type") != "CallExpr" or cmd.get("Assigns") or len(args) != 2:
            raise Keep("command substitution")
        name = literal(args[0])
        tool = name.rsplit("/", 1)[-1]
        if tool not in ("dirname", "basename"):
            raise Keep("command substitution")
        parts = args[1]["Parts"]
        if len(parts) != 1 or parts[0].get("Dollar"):
            raise Keep("command substitution")
        arg = parts[0]
        if arg["Type"] == "SglQuoted":
            path = arg.get("Value", "")
        elif arg["Type"] == "DblQuoted" and len(arg.get("Parts", [])) == 1 and literal(arg):
            path = literal(arg)
            if "\\" in path:
                raise Keep("command substitution")
        elif re.fullmatch(r"[a-zA-Z0-9_./+-]+", literal(args[1])):
            path = literal(args[1])
        else:
            raise Keep("command substitution")
        if path.startswith("-") or not self.coreutils(name):
            raise Keep("command substitution")
        # GNU coreutils on Linux treats // like /. Keep interior slashes,
        # and strip trailing newlines as Bash does on substitution.
        base = path.rstrip("/")
        if tool == "basename":
            result = base.rpartition("/")[2] if base else "/" if path else ""
        else:
            result = base.rpartition("/")[0].rstrip("/") or ("/" if path.startswith("/") else ".")
        return result.rstrip("\n")

    def is_plain(self, value):
        """Whether a run-time value surely makes one field."""
        return False

    def word(self, word, assignment=False):
        # Only unquoted expansion bytes split fields. A quoted empty
        # string creates a field, while an unquoted empty value does not.
        if word.get("Type", "Word") != "Word":
            raise Keep("unsupported test operand")
        fields = []
        current = None
        parts = word.get("Parts", [])
        for part in parts:
            kind = part["Type"]
            value = part.get("Value", "")
            if part.get("Dollar") and kind in ("SglQuoted", "DblQuoted"):
                raise Keep("special quoting")
            if kind == "Lit":
                if "\\" in value:
                    raise Keep("backslash")
                if re.search("(^|[:=])~", value):
                    raise Keep("tilde expansion")
                if re.search(r"[{}]", value):
                    raise Keep("brace expansion")
            elif kind == "DblQuoted":
                pieces = []
                for inner in part.get("Parts", []):
                    if inner["Type"] == "Lit":
                        piece = inner.get("Value", "")
                        if not self.runtime and ("!" in piece or not re.fullmatch(r'(?:[^\\]|\\["$`\\])*', piece)):
                            raise Keep("expansion or escape in double quotes")
                        piece = re.sub(r'\\(["$`\\])', r'\1', piece)
                    else:
                        piece = self.expand(inner, True)
                    pieces.append(piece)
                value = join(pieces)
            elif kind != "SglQuoted":
                value = self.expand(part, False)
            if not assignment and kind not in ("SglQuoted", "DblQuoted"):
                if self.is_plain(value):
                    current = join([current or "", value])
                    continue
                if not isinstance(value, str):
                    raise Keep("unquoted runtime expansion")
                if re.search(r"[*?\[]", value) and "noglob" not in self.options:
                    raise Keep("glob")
                if kind != "Lit":
                    for piece in re.findall(r"[ \t\n]+|[^ \t\n]+", value):
                        if piece[0] in " \t\n":
                            if current is not None:
                                fields.append(current)
                                current = None
                        else:
                            current = join([current or "", piece])
                    continue
            current = join([current or "", value])
        if current is not None:
            fields.append(current)
        return fields

    def assign(self, arg):
        name = arg["Name"]["Value"]
        if self.runtime and (self.program or self.depth):
            raise Keep("assignment after a run or inside a runtime branch")
        if arg.get("Append") or "Index" in arg or name in self.empty_arrays:
            raise Keep("complex assignment")
        if (name in SPECIAL or name in INHERITED or name.startswith(("BASH_", "LC_", "MONITOR_",
                "TRIGGER_", "CPU_PRESSURE_", "IO_PRESSURE_", "MEMORY_PRESSURE_"))
                or (not self.runtime and self.environment(name, assigning=True) is not None)):
            raise Keep(f"assignment to environment or shell variable {name}")
        if "Array" in arg:
            if arg["Array"].get("Elems") or name in self.variables:
                raise Keep("array assignment")
            self.empty_arrays.add(name)
            return
        value = "".join(self.word(arg.get("Value", {}), assignment=True))
        if len(value.encode()) >= 128 * 1024:
            raise Keep("oversized assignment")
        self.variables[name] = value

    def arguments(self, cmd):
        return [field for arg in cmd.get("Args", []) for field in self.word(arg)]

    def test_words(self, cmd):
        if cmd.get("Type") == "TestClause":
            # [[ ... ]] does not split fields. Its right operand may be a
            # pattern, so only compare plain strings without metacharacters.
            test = cmd["X"]
            op = test.get("Op")
            if test["Type"] == "UnaryTest" and op in ("-z", "-n"):
                return [op, "".join(self.word(test["X"], assignment=True))]
            if test["Type"] == "BinaryTest" and op in ("=", "!=", "-gt", "-eq", "-ne"):
                left, right = ("".join(self.word(test[k], assignment=True)) for k in ("X", "Y"))
                if not re.search(r"[*?\\()\[]", right):
                    return [left, op, right]
            raise Keep("runtime or unsupported test")
        args = cmd.get("Args", [])
        if (cmd.get("Type") != "CallExpr" or cmd.get("Assigns") or not args
                or literal(args[0]) not in ("test", "[")):
            raise Keep("keyword if")
        if literal(args[0]) == "[":
            if literal(args[-1]) != "]":
                raise Keep("malformed test")
            args = args[:-1]
        return [word for arg in args[1:] for word in self.word(arg)]

    def condition(self, cond):
        if len(cond) != 1:
            raise Keep("keyword if")
        stmt = cond[0]
        cmd = simple(dict(stmt, Negated=False))
        words = self.test_words(cmd)
        negate = stmt.get("Negated", False)
        if self.runtime and cmd["Type"] == "CallExpr":
            if len(words) == 3 and words[0] == "!" and words[1].startswith("-"):
                negate = not negate
                words = words[1:]
            if len(words) == 2 and words[0] in ("-e", "-f", "-d", "-h", "-L", "-s", "-r", "-w", "-x"):
                # Bash treats descriptor names specially. The interpreter
                # still has private close-on-exec descriptors at this point.
                if words[1].startswith(("/dev/fd/", "/dev/std", "/proc/")):
                    raise Keep("descriptor or process test")
                return Predicate(words[0], words[1], negate)
        if len(words) == 2 and words[0] in ("-z", "-n"):
            result = (words[1] == "") == (words[0] == "-z")
        elif len(words) == 3 and words[1] in ("=", "!="):
            result = (words[0] == words[2]) == (words[1] == "=")
        elif len(words) == 3 and words[0] == words[2] == "0" and words[1] in ("-gt", "-eq", "-ne"):
            result = words[1] == "-eq"
        else:
            raise Keep("runtime or unsupported test")
        return result != negate

    def conditional(self, cmd):
        while cmd.get("Cond"):
            test = self.condition(cmd["Cond"])
            if isinstance(test, Predicate):
                if self.depth >= 16:
                    raise Keep("deeply nested file tests")
                # Neither arm may change the expansion state seen by the
                # other arm or by statements after the branch.
                self.depth += 1
                outer, self.program = self.program, []
                self.sequence(cmd.get("Then", []))
                yes, self.program = self.program, []
                self.conditional(cmd.get("Else", {}))
                outer.append(Branch(test, yes, self.program))
                self.program = outer
                self.depth -= 1
                return
            if test:
                break
            cmd = cmd.get("Else", {})
        self.sequence(cmd.get("Then", []))

    def document(self, redirect):
        # shfmt already removes unquoted backslash-newline pairs. Strip
        # tabs on logical lines before substituting any variable values.
        quoted = any(p["Type"] != "Lit" or "\\" in p.get("Value", "")
                     for p in redirect["Word"]["Parts"])
        if "ClosePos" not in redirect:
            raise Keep("unterminated here-document")
        for part in redirect["Word"]["Parts"]:
            if part.get("Dollar") and (part["Type"] != "SglQuoted" or "\\" in part.get("Value", "")):
                raise Keep("special here-document delimiter")
        pieces = []
        start = True
        for part in redirect.get("Hdoc", {}).get("Parts", []):
            if part["Type"] == "Lit":
                value = part.get("Value", "")
                if not quoted:
                    # shfmt leaves continuations after a pair of literal
                    # backslashes intact. Consume escaped pairs together.
                    value = re.sub(r'\\([$`\\\n])',
                                   lambda m: "" if m[1] == "\n" else m[1], value)
                if redirect["Op"] == "<<-":
                    if start:
                        value = value.lstrip("\t")
                    value = re.sub(r"\n\t+", "\n", value)
                if value:
                    start = value.endswith("\n")
            elif not quoted and part["Type"] in ("ParamExp", "CmdSubst"):
                value = self.expand(part, True)
                start = False
            else:
                raise Keep("here-document expansion")
            pieces.append(value)
        return join(pieces)

    def redirect_target(self, word):
        words = self.word(word)
        if len(words) != 1:
            raise Keep("ambiguous redirect")
        return words[0]

    def redirects(self, stmt):
        return [step for redirect in stmt.get("Redirs", []) for step in self.redirect(redirect)]

    def here_string(self, word):
        return self.word(word, assignment=True)

    def descriptor(self, value):
        # Bash reads the script from 255 and moves out of the way of a
        # redirect to it.
        if not re.fullmatch("[0-9]{1,3}", value) or int(value) > 250:
            raise Keep("unsupported descriptor")
        return int(value)

    def redirect(self, redirect):
        op = redirect["Op"]
        fd = self.descriptor(redirect.get("N", {}).get("Value", "0" if op.startswith("<") else "1"))
        if op in ("<<", "<<-", "<<<"):
            if op == "<<<":
                return [["here", fd, join([*self.here_string(redirect["Word"]), "\n"])]]
            return [["here", fd, self.document(redirect)]]
        target = self.redirect_target(redirect["Word"])
        if op in (">&", "<&"):
            if not isinstance(target, str):
                if self.special(redirect["Word"], target):
                    raise Keep("special redirection path")
                return self.duplicate(op, fd, target)
            if target == "-":
                return [[">&", fd, "-"]]
            if re.fullmatch("[0-9]+", target):
                return [[">&", fd, self.descriptor(target)]]
            if op == "<&" or fd != 1 or not target or target.endswith("-"):
                raise Keep("unsupported descriptor")
            op = "&>"
        if self.special(redirect["Word"], target):
            raise Keep("special redirection path")
        if op in ("&>", "&>>"):
            return [[op[1:], 1, target], [">&", 2, 1]]
        if op not in ("<", ">", ">>", "<>", ">|"):
            raise Keep("unsupported redirection")
        # Nothing here sets noclobber, the only difference of >|.
        return [[">" if op == ">|" else op, fd, target]]

    def special(self, word, target):
        """Whether a path means something else to Bash, or a different file
        to another process. The start of a dynamic one can tell as well."""
        if isinstance(target, str):
            return target.startswith(("/dev/tcp/", "/dev/udp/", "/dev/fd/", "/proc/"))
        return any(start.startswith(("/dev/tcp/", "/dev/udp/", "/dev/fd/", "/proc/self/"))
                   for start in (beginning(word), target[0]) if isinstance(start, str))

    def duplicate(self, op, fd, target):
        raise Keep("dynamic descriptor")

    def statement(self, stmt):
        line = stmt["Pos"]["Line"]
        cmd = simple(stmt, self.runtime)
        if cmd.get("Type") == "IfClause":
            self.conditional(cmd)
            return
        ignore = cmd.get("Type") == "BinaryCmd"
        if ignore:
            if (cmd["Op"] != "||" or literals(cmd["Y"]) not in (["true"], [":"])
                    or simple(cmd["X"], self.runtime).get("Type") != "CallExpr"):
                raise Keep("pipeline or control operator")
            stmt = cmd["X"]
            cmd = simple(stmt, self.runtime)
        redirects = self.redirects(stmt)
        if cmd.get("Type") == "DeclClause" and cmd["Variant"]["Value"] == "declare":
            args = cmd.get("Args", [])
            if len(args) == 2 and literal(args[0].get("Value", {})) == "-a" and "Array" in args[1]:
                self.assign(args[1])
                return
        if cmd.get("Type") != "CallExpr":
            if cmd.get("Type") in ("Subshell", "FuncDecl"):
                raise Keep("subshell or function")
            raise Keep("shell construct " + cmd.get("Type", "redirection"))
        if cmd.get("Assigns"):
            if cmd.get("Args") or ignore or redirects:
                raise Keep("assignment")
            for arg in cmd["Assigns"]:
                self.assign(arg)
            return
        words = self.arguments(cmd)
        if not words:
            if redirects:
                raise Keep("redirection without a command")
            return
        if words[0] in ("true", ":"):
            if redirects:
                self.program.append(Run([":", ""], line, ignore_failure=ignore, redirects=redirects))
            return
        if self.runtime and words[0] == "echo":
            output = echo(words[1:])
            self.program.append(Run(["echo", output], line, ignore_failure=ignore, redirects=redirects))
            return
        if words in (["set", "-f"], ["set", "-o", "noglob"]) and not ignore and not redirects:
            if self.depth:
                raise Keep("conditional shell option")
            self.options.add("noglob")
            return
        replace = words[0] == "exec"
        if replace:
            if ignore or len(words) < 2 or words[1].startswith("-"):
                raise Keep("unsupported exec")
            words = words[1:]
        if words[0] in BUILTINS or words[0] in KEYWORDS:
            raise Keep(f"builtin or keyword {words[0]}")
        if any(ord(c) < 32 and c != "\t" for word in words for c in word):
            raise Keep("control character")
        assigned = frozenset(self.variables.keys() | self.empty_arrays)
        self.program.append(Run(words, line, replace, ignore, assigned, redirects))

    def sequence(self, stmts):
        for stmt in stmts:
            if self.program and isinstance(self.program[-1], Run) and self.program[-1].replace:
                raise Keep(f"non-final exec at line {self.program[-1].line}")
            try:
                self.statement(stmt)
            except Keep as error:
                if " at line " in str(error):
                    raise
                raise Keep(f"{error} at line {stmt['Pos']['Line']}") from error


def evaluate(text, shell, environment, coreutils, runtime=False):
    try:
        stmts, options = parse(text, shell)
        evaluator = Evaluator(environment, coreutils, options, runtime)
        evaluator.sequence(stmts)
        return evaluator
    except (KeyError, IndexError, TypeError, AttributeError, RecursionError, ValueError):
        raise Keep("unrecognized parser output")
