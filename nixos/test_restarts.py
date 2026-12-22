"""Check that another version of Epitaph restarts no service at a switch.

A switch restarts a service when the text of its unit has changed. The text
names store paths, which change with every byte of what built them. So this
evaluates the units with the modules as they are, and with a copy that has
a comment more in every script and builder, and expects the same paths."""

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
MACHINES = ("server", "desktop", "mixed")
# The builder whose path most units name, and what it is made of. A change to
# either restarts almost every service, so make it only for the list of tools,
# and say so in the notes of the release that has it.
SYSTEMD = "nixos/systemd-without-manager.nix"
SYSTEMD_TEXT = "9e9ec1139f22e35c6441ccc319c289ffe982857fe4271b1463edd1b66b5da32f"
BUILDER = re.compile(r"\b(runCommand\w*|writeShell\w+)\b.*''$")


def nix(expression):
    result = subprocess.run(
        ["nix", "--extra-experimental-features", "nix-command flakes", "eval", "--impure", "--json",
         "--option", "allow-import-from-derivation", "false", "--expr", expression],
        capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(result.stderr[-4000:])
    return json.loads(result.stdout)


def copy(target):
    """The files that the modules are made of."""
    files = subprocess.run(["git", "ls-files", "-z", "flake.nix", "flake.lock", "nixos", "userspace/init", "tests/nixos"],
                           cwd=ROOT, capture_output=True, text=True, check=True).stdout
    for name in filter(None, files.split("\0")):
        if (ROOT / name).is_file():
            (target / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / name, target / name)


def comment(tree):
    """Make another version of the modules, which does the same."""
    changed = 0
    for path in sorted(tree.rglob("*")):
        if not path.is_file() or path == tree / SYSTEMD:
            continue
        mark = "Another version."
        if path.suffix in (".py", ".sh"):
            text = path.read_text() + f"\n# {mark}\n"
        elif path.suffix in (".c", ".rs"):
            text = path.read_text() + f"\n// {mark}\n"
        elif path.suffix == ".nix":
            lines = [f"# {mark}"]
            for line in path.read_text().split("\n"):
                lines.append(line)
                if BUILDER.search(line):
                    indent = len(line) - len(line.lstrip()) + 2
                    lines.append(" " * indent + f"# {mark}")
            text = "\n".join(lines)
        else:
            continue
        path.write_text(text)
        changed += 1
    return changed


class Restarts(unittest.TestCase):
    def test_another_version_changes_no_unit(self):
        with TemporaryDirectory() as directory:
            trees = [Path(directory).resolve() / name for name in ("this", "other")]
            for tree in trees:
                copy(tree)
            self.assertGreater(comment(trees[1]), 50)

            def units(machine, tree):
                return nix(f'import {trees[0]}/nixos/restarts.nix '
                           f'{{ base = "{trees[0]}"; modules = "{tree}"; machine = "{machine}"; }}')

            with ThreadPoolExecutor(3) as pool:
                found = {(machine, tree): pool.submit(units, machine, tree) for machine in MACHINES for tree in trees}
            for machine in MACHINES:
                this, other = (found[machine, tree].result() for tree in trees)
                self.assertGreater(len(this["system"]), 50)
                for kind in this:
                    with self.subTest(machine=machine, kind=kind):
                        self.assertEqual(this[kind].keys(), other[kind].keys())
                        self.assertEqual([name for name in this[kind] if this[kind][name] != other[kind][name]], [])

    def test_builder_of_systemd(self):
        text = nix(f'''import {ROOT / SYSTEMD} {{
            pkgs = {{ systemd = "/systemd"; runCommandLocal = name: args: text: name + builtins.toJSON args + text; }};
            manager = "/manager";
        }}''')
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), SYSTEMD_TEXT,
                         f"{SYSTEMD} changed, which restarts almost every service at the next switch")


if __name__ == "__main__":
    unittest.main()
