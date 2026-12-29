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


def nightly(number, **changes):
    changes = {"path": ".github/workflows/nightly.yml", "event": "schedule"} | changes
    return run(number, **changes)


class Github:
    """`gh` with one pair of lists for each look: the newest runs of the checks,
    and those of the commit on `main`. The last pair stays. `whole` says how the
    job of that name ended in the runs where it did not pass, `tip` is where
    `main` is, and `count` how many jobs each run has, if not all are given."""

    def __init__(self, *looks, whole=None, tip=COMMIT, count=None):
        self.looks = list(looks)
        self.whole = whole or {}
        self.tip = tip
        self.count = count
        self.slept = 0
        self.started = 0

    def __call__(self, command, **_):
        answer = self.answer(*command[1:])
        return subprocess.CompletedProcess(command, 0, json.dumps(answer), "")

    def answer(self, action, path, *rest):
        if action == "workflow":
            assert (path, *rest) == ("run", "check.yml", "--repo", HERE, "--ref", "main")
            self.started += 1
            return None
        assert action == "api" and path.startswith(f"repos/{HERE}/")
        path = path.removeprefix(f"repos/{HERE}/")
        if path == "branches/main":
            return {"commit": {"sha": self.tip}}
        if path.startswith("actions/runs/"):
            number = int(path.split("/")[2])
            end = self.whole.get(number, "success")
            called = "check / " if number >= 100 else ""
            jobs = [
                {"name": f"{called}{name}", "conclusion": it}
                for name, it in [("lint", "success"), ("whole", end)]
                if it != "missing"
            ]
            return {"jobs": jobs, "total_count": self.count or len(jobs)}
        workflow = path.split("/")[2]
        found = self.looks[0]["head_sha=" in path]
        if "head_sha=" in path:
            assert f"head_sha={COMMIT}" in path and "branch=main" in path
        # A fork may name its workflow as it likes.
        of = lambda it: ("nightly.yml" if "nightly" in it["path"] else "check.yml") == workflow
        return {"workflow_runs": [it for it in found if of(it)]}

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
        self.assertEqual((github.slept, github.started), (0, 0))

    def test_the_night_counts_whatever_became_of_the_rest_of_it(self):
        for end in ("success", "failure"):
            with self.subTest(end):
                self.assertIn("/runs/100\n", look(Github(([nightly(100, conclusion=end)], []))))

    def test_what_does_not_count(self):
        failed = run(9, event="workflow_dispatch", conclusion="failure")
        for name, changes, whole in [
            ("a fork", {"head_repository": {"full_name": "somebody/epitaph-os"}}, "success"),
            ("a fork that is gone", {"head_repository": None}, "success"),
            ("another tree", {"head_commit": {"tree_id": OTHER}}, "success"),
            ("no commit", {"head_commit": None}, "success"),
            ("another workflow", {"path": ".github/workflows/measure.yml"}, "success"),
            ("a smaller run", {}, "skipped"),
            ("a run from before there were levels", {}, "missing"),
            ("a failure", {"conclusion": "failure"}, "failure"),
        ]:
            with self.subTest(name), self.assertRaisesRegex(SystemExit, "runs/9 .failure"):
                look(Github(([run(1, **changes)], [failed]), whole={1: whole, 9: "failure"}))

    def test_a_list_of_jobs_that_goes_on_is_not_believed(self):
        with self.assertRaisesRegex(SystemExit, "runs/1 has 101 jobs"):
            look(Github(([run(1)], []), whole={1: "missing"}, count=101))

    def test_a_whole_run_is_started_if_there_is_none(self):
        going = run(3, event="workflow_dispatch", status="in_progress", conclusion=None)
        ended = run(3, event="workflow_dispatch")
        smaller = run(2)
        github = Github(
            ([smaller], []), ([smaller], []), ([], [going]), ([], [going]), ([], [ended]),
            whole={2: "skipped"},
        )
        self.assertIn("/runs/3\n", look(github))
        self.assertEqual((github.slept, github.started), (4, 1))

    def test_a_run_of_the_commit_is_waited_for(self):
        for going in (run(3, status="queued"), nightly(100, status="in_progress")):
            with self.subTest(going["path"]):
                ended = going | {"status": "completed"}
                github = Github(([], [going]), ([], [going]), ([ended], []), tip=OTHER)
                self.assertIn(f"/runs/{going['id']}\n", look(github))
                self.assertEqual((github.slept, github.started), (2, 0))

    def test_a_later_merge_takes_over(self):
        github = Github(([], []), tip=OTHER)
        self.assertEqual((look(github), github.started), ("", 0))
        cancelled = run(3, conclusion="cancelled")
        github = Github(([], [cancelled]), whole={3: "cancelled"}, tip=OTHER)
        self.assertEqual((look(github), github.started), ("", 0))

    def test_a_run_that_was_cancelled(self):
        old, new = (run(number, conclusion="cancelled") for number in (3, 4))
        github = Github(
            ([], [old]), ([], [old]), ([], [old, new]), whole={3: "cancelled", 4: "cancelled"}
        )
        with self.assertRaisesRegex(SystemExit, "cancelled for .*: [^,]*runs/4$"):
            look(github)
        self.assertEqual(github.started, 1)

    def test_a_failure_stays_one_after_a_later_merge(self):
        github = Github(([], [run(4, conclusion="failure")]), whole={4: "failure"}, tip=OTHER)
        with self.assertRaisesRegex(SystemExit, "has not passed .*runs/4 .failure"):
            look(github)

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
        github = Github(([], []))
        real = Github.__call__
        answer = lambda *its, **more: answers.pop(0) if answers else real(*its, **more)
        with mock.patch.object(Github, "__call__", answer):
            self.assertIn("/runs/1\n", look(github))
        self.assertEqual(github.slept, 1)


if __name__ == "__main__":
    unittest.main()
