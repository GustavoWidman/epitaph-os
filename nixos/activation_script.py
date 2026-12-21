"""Compile activation scripts to programs, like the scripts of services."""

import json
from pathlib import Path
import re

from job_script import INHERITED, Keep, statements
from service_program import compile_program
from unit_scripts import encode, lookup


# Stands for the path of the system in the scripts. The build of the system
# replaces it, in the programs as well.
SYSTEM = "@out@"


class Script:
    """What sets an activation script apart. Nothing is known about its
    environment, and its options are those of a new shell."""

    opaque = SYSTEM

    def __init__(self, closure):
        self.closure = closure
        self.required = {}

    def parse(self, text, shell):
        head, _, _ = text.partition("\n")
        if not re.fullmatch(rf"#! ?{re.escape(shell)}", head):
            raise Keep("another interpreter")
        if text.count(SYSTEM) > text.count(f"systemConfig='{SYSTEM}'"):
            # Nothing may depend on this text at build time.
            raise Keep("path of the system")
        return statements(text), set()

    def environment(self, name, required_value=False):
        if required_value or name in ("HOME", "PATH", "SHELL", "TERM"):
            self.required.setdefault(name, None)
        return [[name]]

    def absent(self, name):
        if name in INHERITED or self.required.get(name, False) is not False:
            return False
        self.required[name] = False
        return True

    def resolve(self, name, path):
        if "/" in name:
            return self.closure.resolve(name, {})
        if path is None:
            raise Keep("search path of the caller")
        return lookup(self.closure, name, path, self.required)

    def coreutils(self, name, path):
        path = Path(self.resolve(name, path))
        return self.closure.coreutils is not None and path == self.closure.coreutils / path.name


def replaced_path(steps):
    """Whether the script exports the search path it got and then sets its
    own before anything could use the first one."""
    if not steps or steps[0] != ["export", "PATH", [["PATH"]]]:
        return False
    for step in steps[1:]:
        if step[:2] == ["export", "PATH"]:
            return isinstance(step[2], str)
        if step[0] not in ("set", "group", "status") or '"PATH"' in json.dumps(step):
            return False
        if step[0] == "group" and any(inner[0] != "status" for inner in step[1]):
            return False
    return False


def compile_script(text, shell, closure, path):
    """The program for the script which will be at this path."""
    script = Script(closure)
    bindings, steps = compile_program(text, shell, script.environment, script.coreutils, script.resolve,
                                      closure.read, script=script)
    if replaced_path(steps):
        # The manager may have no search path.
        steps = steps[1:]
        del script.required["PATH"]
    data = encode(path, 1, (bindings, steps, script.required))
    # The path of the system is longer than the text which stands for it.
    if len(data.encode()) + 256 * data.count(SYSTEM) > 64 * 1024:
        raise Keep("oversized service program")
    return data
