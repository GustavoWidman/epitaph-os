"""Lower shell words, expansions and substitutions to service steps."""

from contextlib import contextmanager
import re

from job_script import INHERITED, SPECIAL, Keep, join, parameter
from service_options import Options
from snippets import literal


PARAMETER_OPS = ("length", ":-", "-", ":=", "=", ":+", "+", ":?", "?", "#", "##", "%", "%%", "/", "//",
                 "^", "^^", ",", ",,", ":", "::")


def constant_arithmetic(expr):
    """Whether arithmetic has no names or expansions."""
    if expr.get("Type") == "Word":
        return all(part["Type"] == "Lit" and part["Value"].isdigit() for part in expr["Parts"])
    return all(constant_arithmetic(expr[side]) for side in ("X", "Y") if side in expr)


def evaluates(node):
    """Whether an expansion evaluates arithmetic, which can read and write
    any name through the values of its operands."""
    return node.get("Type") == "ArithmExp" or not all(map(constant_arithmetic, node.get("Slice", {}).values()))


def mutates(node):
    if isinstance(node, list):
        return any(map(mutates, node))
    if not isinstance(node, dict):
        return False
    return (evaluates(node) or node.get("Op") in (":=", "=") and "Type" not in node
            or any(map(mutates, node.values())))


def contains(node, kind):
    """Whether a syntax tree has a node of this type."""
    if isinstance(node, list):
        return any(contains(child, kind) for child in node)
    return isinstance(node, dict) and (node.get("Type") == kind
                                       or any(contains(child, kind) for child in node.values()))


def reads(node, names):
    """Whether an expansion or arithmetic in the tree can read a name."""
    if isinstance(node, list):
        return any(reads(child, names) for child in node)
    if not isinstance(node, dict):
        return False
    return (evaluates(node) or node.get("Param", {}).get("Value") in names
            or any(reads(child, names) for child in node.values()))


def unquoted(node, name):
    """Whether the tree expands a name outside of double quotes."""
    if isinstance(node, list):
        return any(unquoted(child, name) for child in node)
    if not isinstance(node, dict) or node.get("Type") == "DblQuoted":
        return False
    return node.get("Param", {}).get("Value") == name or any(unquoted(child, name) for child in node.values())


def is_list(word):
    return isinstance(word, list) and any(isinstance(p, list) and p[0].startswith("%") for p in word)


class Words(Options):
    """Expand words, leaving run-time parts in numbered slots.

    The class that lowers statements supplies `isolated`, which compiles
    the body of a substitution.
    """

    @contextmanager
    def simple_expansion(self, unstable=False):
        """Expand the words of a simple command or test. Substitutions in
        them ignore errexit whenever the command does. Take a copy of the
        variables if something later in the command can change them."""
        saved = self.simple_words, self.snapshot
        self.simple_words = True
        self.snapshot |= unstable
        try:
            yield
        finally:
            self.simple_words, self.snapshot = saved

    # A text to find in the installed script instead of its real value.
    opaque = None
    # Whether to rely on names which only ever hold numbers.
    numeric = True

    def change(self, name, value=None):
        """Assign to a name."""
        known = isinstance(value, str)
        self.record(name)
        self.variables[name] = [[name]]
        if not (re.fullmatch("-?[0-9]+", value, re.ASCII) if known
                else value and len(value) == 1 and value[0][0] in self.numbers):
            self.loose.add(name)
        if known and not (self.opaque and self.opaque in value):
            self.variables[name] = value

    def record(self, name):
        for names in self.recording:
            names.add(name)

    def forget(self, name):
        """The name may have another value from here on."""
        self.record(name)
        if name not in self.variables:
            # It can still have a value from the environment.
            self.loose.add(name)
        self.variables[name] = [[name]]

    def evaluated(self, *texts):
        """Arithmetic also evaluates the values of the variables it reads,
        and a value can be an assignment to any other name. A number is
        not. The caller has to try again without `numeric` if one of the
        names in `assumed` turns out to hold something else."""
        names, simple = set(), self.numeric
        for text in texts:
            parts = [text] if isinstance(text, str) else text
            for index, part in enumerate(parts):
                if isinstance(part, str):
                    names.update(re.findall(r"\b[a-zA-Z_]\w*\b", part, re.ASCII))
                    # A digit next to a name makes another name.
                    simple &= not (index and re.match(r"\w", part)
                                   or index + 1 < len(parts) and re.search(r"\w$", part))
                elif part[0].startswith("@"):
                    simple &= part[0] in self.numbers
                else:
                    names.add(part[0])
        names -= SPECIAL
        if simple and names <= self.variables.keys() - self.dynamic.keys() - self.loose:
            self.assumed |= names
        else:
            names |= self.variables.keys()
        for name in names:
            self.forget(name)

    def is_plain(self, value):
        return isinstance(value, list) and all(isinstance(part, list) and part[0] in self.plain for part in value)

    def slot(self, prefix="@"):
        if self.serial >= 8192:
            raise Keep("too many temporary variables")
        self.serial += 1
        slot = prefix + str(self.serial)
        # Statements which are lowered twice get the same slots, not always
        # for the same values.
        self.numbers.discard(slot)
        self.plain.discard(slot)
        return slot


    def charge(self, fields):
        for word in fields:
            self.space -= 1 + (len(word) if isinstance(word, str)
                               else sum(len(part) if isinstance(part, str) else 1 for part in word))
            if self.space < 0:
                raise Keep("oversized expansion")
        return fields


    def braces(self, text, depth=0):
        if depth > 16 or self.remaining <= 0:
            raise Keep("oversized brace expansion")
        start = text.find("{")
        if start < 0:
            self.remaining -= 1
            if text:
                yield text
            return
        level, last = 1, start + 1
        choices = []
        for end in range(last, len(text)):
            c = text[end]
            if c == "{":
                level += 1
            elif c == "}":
                level -= 1
                if not level:
                    break
            elif c == "," and level == 1:
                choices.append(text[last:end])
                last = end + 1
        else:
            raise Keep("unbalanced brace expansion")
        group = text[start+1:end]
        prefix, suffix = text[:start], text[end+1:]
        if choices:
            choices.append(text[last:end])
        elif span := re.fullmatch(r"(-?\d+|[a-zA-Z])\.\.(-?\d+|[a-zA-Z])(?:\.\.(-?\d+))?", group):
            letters = span[1].isalpha()
            if letters != span[2].isalpha():
                raise Keep("mixed brace range")
            start, end = map(ord if letters else int, span.group(1, 2))
            stride = max(1, abs(int(span[3] or 1))) * (1 if start <= end else -1)
            pad = max(len(span[1]), len(span[2])) if any(re.match("-?0[0-9]", x) for x in span.group(1, 2)) else 0
            choices = (chr(i) if letters else str(i).zfill(pad)
                       for i in range(start, end + (1 if stride > 0 else -1), stride))
        else:
            raise Keep("unsupported brace expansion")
        for choice in choices:
            yield from self.braces(prefix + choice + suffix, depth + 1)


    def fields(self, parts):
        pieces = []
        for part in parts:
            kind = part["Type"]
            tag = "q" if kind in ("SglQuoted", "DblQuoted") else "lit" if kind == "Lit" else "split"
            value = join(super().word({"Parts": [part]}, True))
            if tag == "lit" and any(x in value for x in ("[[:", "[[.", "[[=")):
                raise Keep("locale-specific glob class")
            pieces.append([tag, value])
        flags = sum(1 << i for i, key in enumerate(("dotglob", "nullglob", "noglob")) if key in self.options)
        slot = self.slot("%")
        self.program.append(["fields", slot, pieces, self.shell, flags])
        return self.charge([[[slot]]])


    def here_string(self, word):
        return super().here_string(self.tilde(word))


    def document(self, redirect):
        # shfmt can consume an inner delimiter that Bash takes as the
        # end of the outer document. Do not run that different parse.
        def nested(node, key):
            if isinstance(node, list):
                return any(nested(child, key) for child in node)
            return isinstance(node, dict) and (key in node or any(nested(child, key) for child in node.values()))

        if nested(redirect.get("Hdoc"), "Hdoc"):
            raise Keep("nested here-document")
        # An arithmetic error in a document does not end the script.
        if nested(redirect.get("Hdoc"), "Slice"):
            raise Keep("substring in a here-document")
        return super().document(redirect)


    def tilde(self, word):
        """Put the home directory in place of a leading tilde. The homes of
        other users and the later tildes of an assignment stay with Bash."""
        parts = word.get("Parts", [])
        text = parts[0].get("Value", "") if parts and parts[0]["Type"] == "Lit" else ""
        if not re.match("~(/|$)", text) or text == "~" and len(parts) > 1:
            return word
        if "HOME" in self.variables:
            # Some builds of Bash still use the value it started with.
            raise Keep("tilde after an assignment to HOME")
        home = {"Type": "ParamExp", "Param": {"Value": "HOME"}}
        rest = [dict(parts[0], Value=text[1:])] if text != "~" else []
        return dict(word, Parts=[{"Type": "DblQuoted", "Parts": [home]}, *rest, *parts[1:]])


    def redirect_target(self, word):
        with self.processes():
            words = self.word(self.tilde(word))
        if len(words) == 1 and not is_list(words[0]):
            return words[0]
        parts = [part for part in word.get("Parts", []) if part["Type"] != "CmdSubst"]
        if contains(parts, "ArithmExp") or contains(parts, "CmdSubst"):
            # Bash expands an ambiguous target once more for its message.
            raise Keep("nested expansion in a redirect target")
        slot = self.slot()
        self.program.append(["target", slot, words])
        return [[slot]]


    def pattern(self, word):
        parts = []
        for part in word.get("Parts", []):
            value = join(super().word({"Parts": [part]}, True))
            if part["Type"] in ("SglQuoted", "DblQuoted"):
                if isinstance(value, str):
                    value = re.sub(r"[][?*^!#%().:=|\\-]", lambda m: "\\" + m[0], value)
                else:
                    slot = self.slot()
                    self.program.append(["literal-pattern", slot, value])
                    value = [[slot]]
            parts.append(value)
        return join(parts)


    def replacement(self, word):
        # Preserve literal backslashes and ampersands until after expansion.
        # Only then do we know the text matched by the pattern.
        parts = []
        for part in word.get("Parts", []):
            kind = part["Type"]
            if kind == "Lit" and "\\" in part["Value"]:
                text = part["Value"]
                if re.search(r"\\[^\\&/]|[{}~]", text):
                    raise Keep("complex replacement escape")
                value = re.sub(r"\\([\\&/])", lambda m: "/" if m[1] == "/" else m[0], text)
            else:
                value = join(super().word({"Parts": [part]}, True))
            if kind in ("DblQuoted", "SglQuoted"):
                if isinstance(value, str):
                    value = re.sub(r"[\\&]", lambda m: "\\" + m[0], value)
                else:
                    slot = self.slot()
                    self.program.append(["literal-replacement", slot, value])
                    value = [[slot]]
            parts.append(value)
        return join(parts)


    def parameter_op(self, part, name, quoted):
        if name in self.arrays and name not in self.dynamic:
            # No variable holds the first element of a fixed array.
            raise Keep("array expansion")
        exp = part.get("Exp", {})
        if part.get("Length"):
            op = "length"
        elif "Repl" in part:
            op = "//" if part["Repl"].get("All") else "/"
        elif "Slice" in part:
            op = "::" if "Length" in part["Slice"] else ":"
        else:
            op = exp.get("Op")
        if op not in PARAMETER_OPS or op[0] in "^," and exp.get("Word"):
            raise Keep("unsupported parameter operator")
        if any(p["Type"] == "SglQuoted" or (not quoted and p["Type"] == "DblQuoted")
                              for p in exp.get("Word", {}).get("Parts", [])):
            raise Keep("quoted default in split word")
        if op in (":=", "="):
            self.assignable(name)
            self.change(name)
        start = len(self.program)
        replacement = ""
        if "Repl" in part:
            value = self.pattern(part["Repl"].get("Orig", {}))
            replacement = self.replacement(part["Repl"].get("With", {}))
        elif "Slice" in part:
            value = self.offset(part["Slice"]["Offset"]) if "Offset" in part["Slice"] else ""
            count = len(self.program)
            if "Length" in part["Slice"]:
                replacement = self.offset(part["Slice"]["Length"])
            if len(self.program) > count:
                # Bash skips the length for an offset outside the value.
                raise Keep("nested expansion in the length of a substring")
        elif op.startswith(("#", "%")):
            value = self.pattern(exp.get("Word", {}))
        elif op in ("?", ":?") and not exp.get("Word", {}).get("Parts"):
            # An explicit word which expands to nothing is an empty
            # diagnostic. Only an absent word selects Bash's default.
            value = "parameter not set" if op == "?" else "parameter null or not set"
        else:
            value = join(self.word(exp.get("Word", {}), True))
        prepare = self.program[start:]
        del self.program[start:]
        slot = self.slot()
        self.program.append(["param", slot, name, op, value, replacement, prepare, self.shell])
        return [[slot]]


    def word(self, word, assignment=False):
        parts = word.get("Parts", [])
        if literal(word) == "[":
            # A lone bracket opens no pattern. This is usually the command.
            return ["["]
        if not assignment and len(parts) == 1 and parts[0]["Type"] == "DblQuoted":
            quoted = parts[0].get("Parts", [])
            if len(quoted) == 1 and not parts[0].get("Dollar"):
                part = quoted[0]
                if parameter(part) == "@" and self.params is not None:
                    return self.charge(self.params)
                name = parameter(part, "Index")
                if name in self.arrays and literal(part.get("Index", {})) == "@":
                    return self.charge(self.arrays[name])
        if not assignment and len(parts) == 1 and parts[0]["Type"] == "Lit" and "{" in parts[0]["Value"]:
            fields = []
            for text in self.braces(parts[0]["Value"]):
                fields.extend(self.word({"Parts": [{"Type": "Lit", "Value": text}]}))
            return self.charge(fields)
        if any(part["Type"] == "ProcSubst" for part in parts):
            return [join([self.process(part) if part["Type"] == "ProcSubst" else self.quoted(part) for part in parts])]
        start = len(self.program)
        try:
            if not assignment and "IFS" in self.variables and any(
                    p["Type"] not in ("Lit", "SglQuoted", "DblQuoted") for p in parts):
                return self.fields(parts)
            result = super().word(word, assignment)
        except Keep as error:
            if assignment or str(error) not in ("glob", "unquoted runtime expansion"):
                raise
            del self.program[start:]
            return self.fields(parts)
        return self.charge(result)


    def quoted(self, part):
        """Expand a part next to a process substitution."""
        if part["Type"] not in ("Lit", "SglQuoted", "DblQuoted"):
            raise Keep("process substitution in a split word")
        return join(self.word({"Parts": [part]}))


    @contextmanager
    def processes(self):
        """Allow process substitutions in the words of a command, which
        closes their pipes when it ends."""
        saved, self.spawns = self.spawns, True
        try:
            yield
        finally:
            self.spawns = saved


    def process(self, part):
        if not self.spawns or part["Op"] != "<(" or not part.get("Stmts"):
            raise Keep("process substitution")
        if self.tracing():
            # It writes its trace while the command runs.
            raise Keep("trace of a process substitution")
        self.spawned = True
        slot = self.slot()
        saved = self.variables.copy()
        # In a condition, only one in the words ignores errexit, too.
        self.level += 1
        body = self.isolated(part["Stmts"], self.ignored and self.simple_words)
        self.level -= 1
        self.variables = saved
        self.program.append(["process", slot, body])
        return [[slot]]


    def element(self, part, name, quoted):
        """Expand something other than all elements of a run-time array."""
        index = literal(part["Index"])
        slot = self.slot()
        if part.get("Length") and index in ("@", "*"):
            self.program.append(["count", slot, name, self.dynamic[name]])
        elif any(key in part for key in ("Length", "Exp", "Repl", "Slice", "Excl")):
            raise Keep("array expansion")
        elif index == "*" and quoted:
            self.program.append(["special", slot, "*", self.arrays[name]])
        elif re.fullmatch("0|[1-9][0-9]{0,8}", index):
            self.program.append(["element", slot, name, self.dynamic[name], int(index)])
        else:
            raise Keep("array expansion")
        return [[slot]]


    def expand(self, part, quoted):
        if "Index" in part and part.get("Param", {}).get("Value") in self.dynamic:
            return self.element(part, part["Param"]["Value"], quoted)
        name = parameter(part)
        if part["Type"] == "ArithmExp":
            slot = self.slot()
            self.program.append(self.arithmetic_step(part, slot))
            self.numbers.add(slot)
            return [[slot]]
        if name == "*" and self.params is None:
            raise Keep("positional parameters in a trap")
        if name in ("?", "$", "0", "*"):
            slot = self.slot()
            self.program.append(["special", slot, name, (self.params or []) if name == "*" else []])
            if name in ("?", "$"):
                self.numbers.add(slot)
            return [[slot]]
        if self.params is not None:
            if name == "#":
                return str(len(self.params))
            if name and name in "123456789" and len(name) == 1:
                if int(name) <= len(self.params):
                    return self.params[int(name) - 1]
                if "nounset" not in self.options:
                    return ""
        array = parameter(part, "Index", "Length")
        if array in self.arrays and part.get("Length") and literal(part.get("Index", {})) in ("@", "*"):
            return self.lengths.get(array, str(len(self.arrays[array])))
        key = parameter(part, "Length", "Exp", "Repl", "Slice")
        if key and re.fullmatch(r"[a-zA-Z_]\w*", key, re.ASCII) and key not in SPECIAL and any(
                k in part for k in ("Length", "Exp", "Repl", "Slice")):
            return self.parameter_op(part, key, quoted)
        value = [["IFS"]] if name == "IFS" else super().expand(part, quoted)
        if not isinstance(value, str) and not self.is_plain(value) and (
                self.snapshot or "nounset" in self.options and name and not self.deferred):
            # A later expansion can mutate this name. Under nounset even
            # a read can abort before the next substitution runs.
            slot = self.slot()
            self.program.append(["set", slot, value, "last"])
            return [[slot]]
        return value


    @contextmanager
    def expanded(self):
        """Expand a list of words. Bash splits them and looks for matching
        files only after it has run every substitution."""
        start = len(self.program)
        yield
        self.program[start:] = sorted(self.program[start:], key=lambda step: step[0] == "fields")


    def arguments(self, cmd):
        previous, self.snapshot = self.snapshot, self.snapshot or mutates(cmd.get("Args", []))
        with self.processes():
            with self.expanded():
                words = super().arguments(dict(cmd, Args=list(map(self.tilde, cmd.get("Args", [])))))
        self.snapshot = previous
        return words


    def substitution(self, part):
        if not self.tracing():
            try:
                return super().substitution(part)
            except Keep:
                pass
        stmts = part.get("Stmts", [])
        if not stmts or any(part.get(k) for k in ("Backquotes", "TempFile", "ReplyVar")):
            raise Keep("command substitution")
        slot = self.slot()
        if len(stmts) == 1 and not stmts[0].get("Cmd") and stmts[0].get("Redirs"):
            if any(p["Type"] not in ("Lit", "DblQuoted", "SglQuoted") for p in stmts[0]["Redirs"][0]["Word"]["Parts"]):
                raise Keep("split file substitution")
            redirects = self.redirects(stmts[0])
            if len(redirects) != 1 or redirects[0][:2] != ["<", 0]:
                raise Keep("redirection-only substitution")
            self.program.append(["read-file", slot, redirects[0][2]])
            return [[slot]]
        saved = self.variables.copy()
        body = self.isolated(stmts, self.ignored, substitution=True)
        self.variables = saved
        self.program.append(["capture", slot, body])
        return [[slot]]


    def target(self, name):
        """Where a loop or read stores a value. Bash sets _ again before
        anything could read it, so that one needs only a slot."""
        if name == "_":
            return self.slot()
        self.assignable(name)
        return name

    def assignable(self, name):
        if name in ("IFS", "HOME", "PATH"):
            return
        if (name in SPECIAL | INHERITED or name.startswith(("BASH_", "LC_", "MONITOR_",
                "TRIGGER_", "CPU_PRESSURE_", "IO_PRESSURE_", "MEMORY_PRESSURE_"))
                or name in self.arrays or not re.fullmatch(r"[a-zA-Z_]\w*", name, re.ASCII)):
            raise Keep(f"assignment to environment or shell variable {name}")
