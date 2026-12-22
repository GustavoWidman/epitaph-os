"""Check that Epitaph has no package built that the binary cache has.

With Epitaph the package of systemd is another one. A module that hands it
to a program makes a program that the cache does not know, which a machine
then compiles. So this compares what the server of the tests is built from
with Epitaph and without it. Nothing is built or fetched."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
# What nix builds the units, the activation and the firewall of Epitaph with.
# The binary cache has these. Look there before adding one.
TOOLS = re.compile(r"(coreutils|lkl|shfmt)-[0-9]")


def run(*command):
    result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(result.stderr[-4000:])
    return result.stdout


def nix(*arguments):
    return run("nix", "--extra-experimental-features", "nix-command flakes", *arguments)


def derivations(arch, suffix):
    """The derivation of the server, and all that it is built from."""
    system = nix("eval", "--raw", f".#packages.{arch}-linux.nixos-{arch}-server{suffix}.drvPath")
    paths = run("nix-store", "--query", "--requisites", system).split()
    return system, {path for path in paths if path.endswith(".drv")}


def packages(system, new):
    """The packages that `system` needs among the derivations `new`.

    What makes a configuration has no source or is for this machine alone,
    and nix builds it with what it needs. A package has a source and comes
    from the cache, so what it was built from does not matter."""
    shown = json.loads(nix("derivation", "show", *new))
    shown = {Path(path).name: derivation for path, derivation in shown.get("derivations", shown).items()}
    found, seen, ahead = set(), set(), [Path(system).name]
    while ahead:
        path = ahead.pop()
        if path in seen or path not in shown:
            continue
        seen.add(path)
        derivation = shown[path]
        env = derivation.get("structuredAttrs") or derivation["env"]
        if (env.get("src") or env.get("srcs")) and env.get("preferLocalBuild") not in ("1", True):
            found.add(path.split("-", 1)[1].removesuffix(".drv"))
            continue
        inputs = derivation.get("inputDrvs") or derivation["inputs"]["drvs"]
        ahead += [Path(name).name for name in inputs]
    return found


class Cached(unittest.TestCase):
    def test_packages_are_those_of_nixpkgs(self):
        def changed(arch):
            with ThreadPoolExecutor(2) as pool:
                (_, plain), (system, epitaph) = pool.map(lambda suffix: derivations(arch, suffix), ("", "-epitaph"))
            self.assertGreater(len(plain & epitaph), 1000)
            return {name for name in packages(system, epitaph - plain) if not TOOLS.match(name)}

        arches = ("x86_64", "aarch64")
        with ThreadPoolExecutor(2) as pool:
            for arch, found in zip(arches, pool.map(changed, arches)):
                with self.subTest(arch=arch):
                    self.assertEqual(found, set())


if __name__ == "__main__":
    unittest.main()
