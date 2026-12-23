#!/usr/bin/env python3
"""checked.py REPOSITORY COMMIT TREE: waits until `check` has passed for the
tree of a commit of `main`, and fails if it does not.

A pull request that `main` has not moved away from is merged with the tree
that its checks ran on, so there is mostly nothing to wait for. Otherwise the
check of the commit on `main` has to pass.

GitHub says which run had which tree. Anybody can have `check` run by opening
a pull request, and give an artifact any name, so nothing that a run left
counts, and no run of another repository's branch."""

import json
import subprocess
import sys
import time

WORKFLOW = ".github/workflows/check.yml"
# How long the check of the commit may take, with a minute between two looks.
LOOKS = 60


def runs(repository, query):
    path = f"repos/{repository}/actions/workflows/check.yml/runs?per_page=100&{query}"
    for wait in (15, 30, None):
        answer = subprocess.run(["gh", "api", path], capture_output=True, text=True)
        if answer.returncode == 0:
            return json.loads(answer.stdout)["workflow_runs"]
        if wait:
            time.sleep(wait)
    raise SystemExit(f"GitHub does not tell the runs of check: {answer.stderr}")


def passed(run, repository, tree):
    """Whether this run of the checks speaks for the tree."""
    return (
        run["path"] == WORKFLOW
        and run["status"] == "completed"
        and run["conclusion"] == "success"
        and (run["head_repository"] or {}).get("full_name") == repository
        and (run["head_commit"] or {}).get("tree_id") == tree
    )


def find(repository, commit, tree):
    """The run that passed for the tree, None while one may still pass."""
    for run in runs(repository, "status=success"):
        if passed(run, repository, tree):
            return run
    # The list of the runs that passed may lag behind the runs themselves.
    own = runs(repository, f"event=push&branch=main&head_sha={commit}")
    for run in own:
        if passed(run, repository, tree):
            return run
    if own and all(run["status"] == "completed" for run in own):
        ends = ", ".join(f"{run['html_url']} ({run['conclusion']})" for run in own)
        raise SystemExit(f"check has not passed for {commit}: {ends}")
    return None


def main(repository, commit, tree):
    for _ in range(LOOKS):
        if run := find(repository, commit, tree):
            print(f"{run['html_url']} passed for the tree {tree}")
            return
        time.sleep(60)
    raise SystemExit(f"check has not ended for {commit}")


if __name__ == "__main__":
    main(*sys.argv[1:])
