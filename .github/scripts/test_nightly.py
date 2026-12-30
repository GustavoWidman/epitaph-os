"""Check which parts of the nightly run are due after what changed."""

from contextlib import redirect_stdout
import io
import os
import tempfile
import unittest
from unittest import mock

import nightly
import plan

TREE = plan.Tree(plan.ROOT)


PASSED = {"check / lint": "success", "check / whole": "success",
          "Linux for aarch64 (1/2)": "success", "Linux for aarch64 (2/2)": "success",
          "Release kernel for x86_64": "success", "Package from source for x86_64": "success"}
FAILED = PASSED | {"Linux for aarch64 (2/2)": "failure"}


def parts(changed, history=None, has_passed=False):
    history = [("last", PASSED)] if history is None else history
    history = [(commit, f"run of {commit}", jobs) for commit, jobs in history]
    return nightly.due(TREE, history, has_passed, lambda commit: changed.get(commit))


def due(*arguments, **options):
    return {name for name, is_due in parts(*arguments, **options).items() if is_due is True}


class Due(unittest.TestCase):
    def test_nothing_is_due_if_nothing_but_documents_changed(self):
        self.assertEqual(due({"last": []}), set())
        self.assertEqual(due({"last": ["docs/testing.md", "readme.md", "crates/ext4/readme.md"]}), set())

    def test_a_part_is_due_for_the_files_that_it_looks_at(self):
        everything = {"check", "reference", "release_kernel", "package"}
        for path, parts in {
            "crates/kernel/src/main.rs": {"check", "release_kernel", "package"},
            "crates/unit/src/lib.rs": everything,
            "userspace/tests/cases/src/bin/rseq.rs": everything,
            "flake.lock": everything,
            "nixos/installed/package.nix": {"check", "package"},
            "nixos/server.nix": {"check"},
        }.items():
            with self.subTest(path):
                self.assertEqual(due({"last": [path, "docs/testing.md"]}), parts)

    def test_the_checks_also_pass_in_a_pull_request(self):
        changed = {"last": ["nixos/server.nix"]}
        self.assertEqual(due(changed, has_passed=True), set())

    def test_what_failed_waits_for_a_change(self):
        history = [("last", FAILED)]
        found = parts({"last": ["docs/testing.md"]}, history)
        self.assertEqual(found.pop("reference"), "run of last")
        self.assertEqual(set(found.values()), {False})
        self.assertEqual(due({"last": ["userspace/tests/net/dhcp.sh"]}, history),
                         {"check", "reference", "release_kernel", "package"})

    def test_the_newest_failure_shows_until_the_part_passed(self):
        skipped = dict.fromkeys(PASSED, "skipped")
        history = [("newest", skipped), ("newer", FAILED), ("older", FAILED), ("oldest", PASSED)]
        changed = {"newest": [], "newer": [], "older": [], "oldest": ["userspace/tests/net/dhcp.sh"]}
        self.assertEqual(parts(changed, history)["reference"], "run of newer")
        self.assertIs(parts(changed | {"oldest": []}, history)["reference"], False)

    def test_a_part_that_did_not_end_is_due(self):
        for end in ("skipped", "cancelled"):
            with self.subTest(end):
                history = [("last", PASSED | {"Linux for aarch64 (2/2)": end})]
                self.assertEqual(due({"last": []}, history), {"reference"})

    def test_a_commit_that_nobody_has_tells_nothing(self):
        self.assertEqual(due({}), {"check", "reference", "release_kernel", "package"})
        self.assertEqual(due({}, [("last", FAILED)]), {"check", "reference", "release_kernel", "package"})


class Outputs(unittest.TestCase):
    """What the jobs read, for a `main` whose last night was `history`."""

    def outputs(self, event, jobs, conclusion="failure"):
        head = plan.git("rev-parse", "HEAD", root=plan.ROOT).strip()
        run = {"head_sha": head, "html_url": "https://github.com/run", "conclusion": conclusion}
        with (
            tempfile.NamedTemporaryFile("r") as file,
            mock.patch.dict(os.environ, {"GITHUB_EVENT_NAME": event, "GITHUB_OUTPUT": file.name}),
            mock.patch.object(nightly.checked, "runs", lambda *_: [run]),
            mock.patch.object(nightly.checked, "jobs", lambda *_: jobs),
            mock.patch.object(nightly.checked, "passed", lambda _, trees: None),
            redirect_stdout(io.StringIO()),
        ):
            nightly.main("GustavoWidman/epitaph-os")
            return dict(line.split("=", 1) for line in file.read().splitlines())

    def test_a_failure_is_named_with_its_run(self):
        self.assertEqual(self.outputs("schedule", FAILED), {
            "check": "false", "reference": "false", "release_kernel": "false", "package": "false",
            "failed": "Linux for aarch64 in https://github.com/run",
        })

    def test_a_run_by_hand_has_every_part(self):
        self.assertEqual(self.outputs("workflow_dispatch", FAILED), {
            "check": "true", "reference": "true", "release_kernel": "true", "package": "true",
            "failed": "",
        })

    def test_a_run_that_somebody_cancelled_says_nothing(self):
        found = self.outputs("schedule", FAILED, conclusion="cancelled")
        self.assertEqual((found["check"], found["reference"], found["failed"]), ("true", "true", ""))

    def test_the_tree_of_main_is_among_those_that_count(self):
        self.assertIn(plan.git("rev-parse", "HEAD^{tree}", root=plan.ROOT).strip(), nightly.trees())


if __name__ == "__main__":
    unittest.main()
