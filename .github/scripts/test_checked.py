"""Check which run of the checks a release believes, with answers as the API
of GitHub gives them."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import subprocess
import unittest
from unittest import mock

import checked

HERE = "GustavoWidman/epitaph-os"
COMMIT = "2f90bddb697fbeff8479a11654229cac58acee43"
TREE = "039fd99ab84b384e0587607653c1da7b05e901ca"
OTHER = "5817d5c2b0000000000000000000000000000000"


def run(number, **changes):
    """What the API says of a run, without the parts that nothing reads."""
    return {
        "id": number,
        "path": ".github/workflows/check.yml",
        "event": "pull_request",
        "status": "completed",
        "conclusion": "success",
        "head_repository": {"full_name": HERE},
        "head_commit": {"tree_id": TREE},
        "html_url": f"https://github.com/{HERE}/actions/runs/{number}",
    } | changes


class Github:
    """`gh api` with one pair of lists for each look: the runs that passed,
    and those of the commit on `main`. The last pair stays. `tip` is where
    `main` is."""

    def __init__(self, *looks, tip=COMMIT):
        self.looks = list(looks)
        self.tip = tip
        self.slept = 0

    def __call__(self, command, **_):
        path = command[2]
        assert command[:2] == ["gh", "api"]
        if path == f"repos/{HERE}/branches/main":
            answer = json.dumps({"commit": {"sha": self.tip}})
            return subprocess.CompletedProcess(command, 0, answer, "")
        assert path.startswith(f"repos/{HERE}/actions/workflows/check.yml/runs?")
        found, own = self.looks[0]
        if "head_sha=" in path:
            assert f"head_sha={COMMIT}" in path and "branch=main" in path
            found = own
        return subprocess.CompletedProcess(command, 0, json.dumps({"workflow_runs": found}), "")

    def sleep(self, _):
        self.slept += 1
        if len(self.looks) > 1:
            self.looks.pop(0)


def look(github):
    out = io.StringIO()
    with (
        mock.patch.object(checked.subprocess, "run", github),
        mock.patch.object(checked.time, "sleep", github.sleep),
        redirect_stdout(out),
        redirect_stderr(io.StringIO()),
    ):
        checked.main(HERE, COMMIT, TREE)
    return out.getvalue()


class Checked(unittest.TestCase):
    def test_the_pull_request_of_the_same_tree_counts(self):
        github = Github(([run(1, head_commit={"tree_id": OTHER}), run(2)], []))
        self.assertIn("/runs/2\n", look(github))
        self.assertEqual(github.slept, 0)

    def test_what_does_not_count(self):
        cancelled = run(9, event="push", conclusion="cancelled")
        for name, changes in {
            "a fork": {"head_repository": {"full_name": "somebody/epitaph-os"}},
            "a fork that is gone": {"head_repository": None},
            "another tree": {"head_commit": {"tree_id": OTHER}},
            "no commit": {"head_commit": None},
            "another workflow": {"path": ".github/workflows/measure.yml"},
            "a failure": {"conclusion": "failure"},
            "a draft": {"conclusion": "skipped"},
            "a run that goes on": {"status": "in_progress", "conclusion": None},
        }.items():
            with self.subTest(name), self.assertRaisesRegex(SystemExit, "runs/9 .cancelled"):
                look(Github(([run(1, **changes)], [cancelled])))

    def test_the_check_of_the_commit_is_waited_for(self):
        going = run(3, event="push", status="in_progress", conclusion=None)
        github = Github(([], []), ([], [going]), ([], [going]), ([], [run(3, event="push")]))
        self.assertIn("/runs/3\n", look(github))
        self.assertEqual(github.slept, 3)

    def test_a_later_merge_takes_over(self):
        cancelled = run(3, event="push", conclusion="cancelled")
        for name, own, tip in [
            ("cancelled for a later one", [cancelled], OTHER),
            ("cancelled twice", [cancelled, cancelled], OTHER),
        ]:
            with self.subTest(name):
                self.assertEqual(look(Github(([], own), tip=tip)), "")
        failed = run(4, event="push", conclusion="failure")
        for name, own, tip in [
            ("cancelled by hand", [cancelled], COMMIT),
            ("a failure before a later merge", [failed], OTHER),
            ("a failure, then cancelled", [failed, cancelled], OTHER),
        ]:
            with self.subTest(name), self.assertRaisesRegex(SystemExit, "has not passed"):
                look(Github(([], own), tip=tip))

    def test_a_check_that_never_ends(self):
        github = Github(([], [run(3, status="queued", conclusion=None)]))
        with self.assertRaisesRegex(SystemExit, "has not ended"):
            look(github)
        self.assertEqual(github.slept, checked.LOOKS)

    def test_a_request_is_made_again(self):
        answers = [
            subprocess.CompletedProcess([], 1, "", "HTTP 502"),
            subprocess.CompletedProcess([], 0, json.dumps({"workflow_runs": [run(1)]}), ""),
        ]
        github = Github()
        with mock.patch.object(github.__class__, "__call__", lambda *_, **__: answers.pop(0)):
            self.assertIn("/runs/1\n", look(github))
        self.assertEqual(github.slept, 1)


if __name__ == "__main__":
    unittest.main()
