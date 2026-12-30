#!/usr/bin/env python3
"""checked.py REPOSITORY COMMIT TREE: waits until a whole run of the checks has
passed for the tree of a commit of `main` and prints the address of that run. It
fails if that run does.

A pull request that raises the version has a whole run, and if `main` has not
moved away from it, it is merged with the tree that its checks ran on, so there
is mostly nothing to wait for. The nightly run may have had the tree as well.
Otherwise this starts a run of `check` on `main`, which is a whole one there. If
`main` is at a later commit by then, the release of that one looks for the
version, and nothing is printed here.

A whole run is one whose job `whole` passed. The smaller runs of other pull
requests skip that job. GitHub says which run had which tree. Anybody can have
`check` run by opening a pull request, and give an artifact any name, so nothing
that a run left counts, and no run of another repository's branch."""

import json
import subprocess
import sys
import time

CHECK, NIGHTLY = "check.yml", "nightly.yml"
WHOLE = "whole"
# How long a whole run may take, with a minute between two looks.
LOOKS = 60


class Overtaken(Exception):
    """A later commit of `main` is to be released instead."""


def gh(*arguments):
    for wait in (15, 30, None):
        answer = subprocess.run(["gh", *arguments], capture_output=True, text=True)
        if answer.returncode == 0:
            return answer.stdout
        if wait:
            time.sleep(wait)
    raise SystemExit(f"GitHub does not answer {' '.join(arguments)}: {answer.stderr}")


def ask(repository, path):
    return json.loads(gh("api", f"repos/{repository}/{path}"))


def runs(repository, workflow, query):
    """The newest runs of a workflow on a branch of this repository."""
    path = f"actions/workflows/{workflow}/runs?per_page=100&{query}"
    return [
        run
        for run in ask(repository, path)["workflow_runs"]
        if run["path"] == f".github/workflows/{workflow}"
        and (run["head_repository"] or {}).get("full_name") == repository
    ]


def runs_of(repository, commit):
    """The runs that may be whole ones of a commit of `main`."""
    query = f"branch=main&head_sha={commit}"
    return [run for workflow in (CHECK, NIGHTLY) for run in runs(repository, workflow, query)]


def jobs(repository, run):
    """What became of the jobs of a run, by their names. Those of a workflow that
    another one calls have the name of the job that does before their own.

    GitHub gives 100 at once, and a night has some 45. Of a longer list the job
    `whole` could be missing here, which would make the run a smaller one."""
    answer = ask(repository, f"actions/runs/{run['id']}/jobs?per_page=100")
    if answer["total_count"] > len(answer["jobs"]):
        count = answer["total_count"]
        raise SystemExit(f"{run['html_url']} has {count} jobs, more than one answer of GitHub")
    return {job["name"]: job["conclusion"] for job in answer["jobs"]}


def whole(repository, run):
    """How the checks of a whole run ended, None if this is no such run."""
    ends = [end for name, end in jobs(repository, run).items() if name.split(" / ")[-1] == WHOLE]
    return ends[0] if ends and ends[0] != "skipped" else None


def passed(repository, trees):
    """The whole run that passed for one of these trees, if there is one. The
    rest of a nightly run says nothing of a release."""
    for workflow, query in ((CHECK, "status=success"), (NIGHTLY, "branch=main")):
        for run in runs(repository, workflow, query):
            has_tree = (run["head_commit"] or {}).get("tree_id") in trees
            if has_tree and whole(repository, run) == "success":
                return run
    return None


def find(repository, commit, tree, before):
    """The run that passed for the tree, None while one may still pass, or False
    if there is none to wait for. `before` has the runs of the commit that were
    there when this started one, if it has."""
    run = passed(repository, {tree})
    if run:
        return run
    own = runs_of(repository, commit)
    if any(run["status"] != "completed" for run in own):
        return None
    ended = [(run["html_url"], whole(repository, run)) for run in own]
    # The list of the runs that passed may lag behind the runs themselves.
    for run, (_, end) in zip(own, ended):
        if end == "success":
            return run
    failed = [f"{url} ({end})" for url, end in ended if end not in (None, "cancelled")]
    if failed:
        raise SystemExit(f"check has not passed for {commit}: {', '.join(failed)}")
    tip = ask(repository, "branches/main")["commit"]["sha"]
    if tip != commit:
        raise Overtaken(f"{tip} came before a whole run of {commit} began")
    cancelled = [url for url, _ in ended if before is not None and url not in before]
    if cancelled:
        raise SystemExit(f"check was cancelled for {commit}: {', '.join(cancelled)}")
    return False if before is None else None


def main(repository, commit, tree):
    before = None
    for _ in range(LOOKS):
        try:
            run = find(repository, commit, tree, before)
        except Overtaken as why:
            print(why, file=sys.stderr)
            return
        if run:
            print(run["html_url"])
            return
        if run is False:
            before = {run["html_url"] for run in runs_of(repository, commit)}
            gh("workflow", "run", CHECK, "--repo", repository, "--ref", "main")
            print(f"started a whole run for {commit}", file=sys.stderr)
        time.sleep(60)
    raise SystemExit(f"check has not ended for {commit}")


if __name__ == "__main__":
    main(*sys.argv[1:])
