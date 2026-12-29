"""Check which parts of the nightly run are due after what changed."""

import unittest

import nightly
import plan

TREE = plan.Tree(plan.ROOT)


def due(changed, history=None, has_passed=True):
    jobs = {"Linux for aarch64 (1/2)": "success", "Linux for aarch64 (2/2)": "success",
            "Release kernel for x86_64": "success", "Package from source for x86_64": "success"}
    history = [("last", jobs)] if history is None else history
    parts = nightly.due(TREE, history, has_passed, lambda commit: changed.get(commit))
    return {name for name, is_due in parts.items() if is_due}


class Due(unittest.TestCase):
    def test_nothing_is_due_if_nothing_changed(self):
        self.assertEqual(due({"last": []}), set())
        self.assertEqual(due({"last": ["docs/testing.md", "readme.md"]}, has_passed=False), {"check"})

    def test_a_part_is_due_for_the_files_that_it_looks_at(self):
        everything = {"reference", "release_kernel", "package"}
        for path, parts in {
            "crates/kernel/src/main.rs": {"release_kernel", "package"},
            "crates/unit/src/lib.rs": everything,
            "userspace/tests/cases/src/bin/rseq.rs": everything,
            "flake.lock": everything,
            "nixos/installed/package.nix": {"package"},
            "nixos/server.nix": set(),
        }.items():
            with self.subTest(path):
                self.assertEqual(due({"last": [path]}), parts)

    def test_what_failed_is_due_until_it_passes(self):
        history = [
            ("newer", {"Linux for aarch64 (1/2)": "success", "Linux for aarch64 (2/2)": "failure",
                       "Release kernel for x86_64": "skipped"}),
            ("older", {"Linux for aarch64 (1/2)": "success", "Release kernel for x86_64": "success"}),
        ]
        changed = {"newer": [], "older": ["userspace/tests/net/dhcp.sh"]}
        self.assertEqual(due(changed, history), {"reference", "release_kernel", "package"})
        self.assertEqual(due(changed | {"older": []}, history), {"package"})

    def test_a_commit_that_nobody_has_tells_nothing(self):
        self.assertEqual(due({}), {"reference", "release_kernel", "package"})


if __name__ == "__main__":
    unittest.main()
