"""Check what the modules say of configurations that no machine boots: which they
refuse, with which message, and what they make of a home.

The tests are in nixos/evaluation-tests.nix. Each of them evaluates the machine
`nixos-x86_64` with other settings, so all of them share one call of Nix, which
builds nothing."""

import json
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
MACHINE = "nixos-x86_64"
# Of those for each machine, and of those for one with Home Manager.
SOME = {"testLateDependency", "testHomeTexts"}


class Evaluation(unittest.TestCase):
    maxDiff = None

    def test_what_the_modules_say(self):
        command = ["nix", "--extra-experimental-features", "nix-command flakes", "eval", "--json",
                   "--show-trace", f".#{MACHINE}.evaluationTests"]
        result = subprocess.run(command, cwd=ROOT, capture_output=True, text=True)
        if result.returncode:
            # The trace is long, and what went wrong is at its end.
            within = re.findall(r"while evaluating the test (test\w+)", result.stderr)
            self.fail(f"Nix fails in {within[-1] if within else 'no test'}:\n{result.stderr[-4000:]}")
        found = json.loads(result.stdout)
        self.assertLessEqual(SOME, set(found["names"]))
        for failure in found["failures"]:
            with self.subTest(failure["name"]):
                self.assertEqual(failure["result"], failure["expected"])


if __name__ == "__main__":
    unittest.main()
