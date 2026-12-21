"""Lower indexed arrays and process substitutions to service steps."""

import re

from job_script import Keep
from service_flow import discards
from service_redirects import Redirects
from service_words import mutates
from snippets import literal


READERS = ("mapfile", "readarray")


def dynamic_arrays(stmts):
    """The names of arrays whose elements the build cannot follow. An array
    assigned once, in a statement of its own, only needs its words."""
    seen, dynamic = set(), set()

    def visit(node, depth):
        if isinstance(node, list):
            for child in node:
                visit(child, depth)
            return
        if not isinstance(node, dict):
            return
        name = node.get("Name", {}).get("Value")
        if "Array" in node:
            if depth or name in seen or node.get("Append"):
                dynamic.add(name)
            seen.add(name)
        elif node.get("Naked") and depth == 0:
            seen.add(name)
        if "Index" in node and "Param" in node and literal(node["Index"]) != "@" and not node.get("Length"):
            dynamic.add(node["Param"]["Value"])
        args = [literal(arg) for arg in node.get("Args", [])] if node.get("Type") == "CallExpr" else []
        if args and (args[0] in READERS or args[0] == "read" and any(re.match("-r*a", arg) for arg in args)):
            dynamic.update(arg for arg in args[1:] if re.fullmatch(r"[a-zA-Z_]\w*", arg, re.ASCII))
        for child in node.values():
            visit(child, depth + 1)

    for stmt in stmts:
        cmd = stmt.get("Cmd", {})
        visit(cmd.get("Assigns", []) if cmd.get("Type") == "CallExpr" and not cmd.get("Args") else [], 0)
        visit(cmd.get("Args", []) if cmd.get("Type") == "DeclClause" else [], 0)
        visit([stmt.get("Redirs", []), {k: v for k, v in cmd.items() if k != "Assigns" or cmd.get("Args")}]
              if cmd.get("Type") != "DeclClause" else stmt.get("Redirs", []), 1)
    return dynamic


class Arrays(Redirects):
    """An array has the list slot `dynamic` maps it to. The interpreter also
    keeps its first element in the variable, which is what a plain
    expansion of an array means."""

    def absent(self, name):
        """Whether the shell starts without this name."""
        return self.environment(name) is None

    def declare_dynamic(self, names):
        for name in sorted(names):
            self.assignable(name)
            # An assignment turns an inherited string into an element.
            if not self.absent(name):
                raise Keep("array of an inherited name")
            self.loose.add(name)
            slot = self.slot("%")
            self.dynamic[name] = slot
            self.arrays[name] = [[[slot]]]
            self.variables[name] = [[name]]

    def dynamic_declaration(self, cmd, args):
        """The name of a run-time array in declare -a outside a function."""
        if cmd["Variant"]["Value"] != "declare" or len(args) != 2 or literal(args[0].get("Value", {})) != "-a":
            return None
        name = args[1].get("Name", {}).get("Value")
        if name not in self.dynamic or any(key in args[1] for key in ("Append", "Index")):
            return None
        if self.calls:
            raise Keep("local array")
        if self.tracing():
            raise Keep("trace of an array declaration")
        return name

    def assign_array(self, arg, name, declared=False):
        """Lower name=(...) and name+=(...)."""
        elems = arg["Array"].get("Elems", [])
        if any("Index" in elem for elem in elems):
            raise Keep("indexed array assignment")
        text = " ".join(self.unparsed(elem) for elem in elems) if self.tracing() else ""
        self.trace("text", [f"{name}{'+' if arg.get('Append') else ''}=({text})"])
        slot = self.dynamic[name]
        values = [[[slot]]] if arg.get("Append") else []
        with self.nested() as body, self.simple_expansion(mutates(elems)):
            with self.expanded():
                for elem in elems:
                    values.extend(self.word(self.tilde(elem["Value"])))
            if discards(body):
                raise Keep("error in an array assignment")
            self.program.append(["array", name, slot, values])
        # The status is that of the last substitution in the elements.
        if any(step[0] in ("capture", "read-file", "param") for step in body):
            body = [["assign", body]]
        step = ["group", body] if len(body) > 1 else body[0]
        if declared:
            self.program.append(step)
        else:
            self.emit(step)

    def read_array(self, args):
        """Lower readarray, which clears the array and never fails."""
        strip = null = False
        args = list(args)
        while args and args[0] in ("-t", "-d"):
            if args.pop(0) == "-t":
                strip = True
            elif not args or args.pop(0) != "":
                raise Keep("readarray option")
            else:
                null = True
        if len(args) != 1 or args[0] not in self.dynamic:
            raise Keep("readarray option")
        self.program.append(["read-array", args[0], self.dynamic[args[0]], null, strip])

    def read_options(self, args):
        """Split the options of read from the names."""
        raw = null = False
        array = None
        args = list(args)
        while args and isinstance(args[0], str) and args[0].startswith("-"):
            option = args.pop(0)[1:]
            if option == "-":
                break
            while option:
                flag, option = option[0], option[1:]
                if flag == "r":
                    raw = True
                elif flag not in ("a", "d") or option or not args:
                    raise Keep("read option")
                elif flag == "a":
                    array = args.pop(0)
                elif args.pop(0) == "":
                    null = True
                else:
                    raise Keep("read option")
        return raw, null, array, args

    def read(self, args, ifs):
        raw, null, array, names = self.read_options(args)
        if array is not None:
            if array not in self.dynamic or names:
                raise Keep("read option")
            self.emit(["read-fields", array, self.dynamic[array], raw, null, ifs])
            return
        if not all(isinstance(name, str) for name in names):
            raise Keep("dynamic read name")
        names = list(map(self.target, names))
        for name in names or ["REPLY"]:
            self.change(name)
        self.emit(["read", raw, null, ifs, names])

    def declare_array(self, cmd, bare=False):
        args = cmd.get("Args", [])
        if name := self.dynamic_declaration(cmd, args):
            if "Array" in args[1]:
                self.assign_array(args[1], name, declared=True)
            self.program.append(["status", 0])
            return
        if (self.depth or cmd["Variant"]["Value"] != "declare" or len(args) != 2
                or literal(args[0].get("Value", {})) != "-a" or "Array" not in args[1]
                or any(key in args[1] for key in ("Append", "Index"))):
            raise Keep("unsupported declaration")
        name = args[1]["Name"]["Value"]
        self.assignable(name)
        self.absent(name)
        if self.tracing() and not bare:
            raise Keep("trace of an array declaration")
        self.trace("text", [f"{name}=({' '.join(self.unparsed(e) for e in args[1]['Array'].get('Elems', []))})"]
                   if self.tracing() else [])
        if name in self.variables:
            raise Keep("array reassignment")
        values = []
        start = len(self.program)
        with self.expanded():
            for elem in args[1]["Array"].get("Elems", []):
                if "Index" in elem:
                    raise Keep("indexed array assignment")
                values.extend(self.word(elem["Value"]))
        if discards(self.program[start:]):
            raise Keep("error in an array assignment")
        slot = self.slot("%")
        if any(not isinstance(v, str) for v in values):
            length = self.slot()
            self.program.append(["values", slot, length, values])
            self.lengths[name] = [[length]]
            values = [[[slot]]]
        self.arrays[name] = values
        self.empty_arrays.add(name)
        self.program.append(["array", name, slot, values])
