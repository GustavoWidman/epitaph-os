#!/usr/bin/env python3
"""nightly.py REPOSITORY: says which parts of the nightly run are due for the
commit of `main` that is checked out, as outputs of a job.

A part is due if a file that it looks at has changed since the last commit for
which it passed. The checks also pass in a whole run of a pull request with the
same files. Documents alone make nothing due.

A part that failed is not run again for the same files, as it would say the same
or hide a test that fails now and then. The output `failed` names it with its
run, for a job to fail until a change makes the part due, or until the jobs of
that run that failed pass when somebody runs them again. A run that somebody
starts by hand has every part."""

import json
import os
import subprocess
import sys

import checked
import plan

FLAKE = ["flake.lock", "flake.nix"]
CODE = ["Cargo.lock", "Cargo.toml", "crates/", "userspace/", *FLAKE]
# The parts, by the start of the names of their jobs, with the files that each
# looks at. `crates` stands for a crate with all that it is built from.
PARTS = {
    # This job fails if any other of the checks does.
    "check": {"jobs": "check / whole", "paths": ["*"]},
    "reference": {
        "jobs": "Linux for aarch64 ",
        # The tests, and the service manager, which they run on Linux.
        "paths": ["crates/xtask/", "userspace/", *FLAKE],
        "crates": "userspace/init",
    },
    "release_kernel": {"jobs": "Release kernel ", "paths": CODE},
    "package": {"jobs": "Package ", "paths": [*CODE, "loader/", "nixos/installed/package.nix"]},
}


def files(tree, part):
    crate = part.get("crates")
    return part["paths"] + [f"{at}/" for at in (tree.built_from(crate) if crate else ())]


def outcome(jobs, part):
    """How a part ended in a run, None if it was not there or did not end."""
    ends = [end for name, end in jobs.items() if name.startswith(part["jobs"])]
    if any(end in ("failure", "timed_out") for end in ends):
        return "failure"
    return "success" if ends and all(end == "success" for end in ends) else None


def changed_since(commit):
    """The files that changed since a commit, None if nobody can tell."""
    try:
        names = plan.git("diff", "--name-only", "--no-renames", "-z", commit, "HEAD", root=plan.ROOT)
    except subprocess.CalledProcessError:
        return None
    return [name for name in names.split("\0") if name]


def due(tree, history, has_passed, changed=changed_since):
    """For each part True if it is due, False if there is nothing new for it, or
    the address of the run in which it failed for the same files. `history` has
    the commits, the addresses and the jobs of the runs, the newest first."""
    documents = tree.areas["documents"]

    def is_same(part, commit):
        patterns, names = files(tree, part), changed(commit)
        return names is not None and not any(
            plan.among(patterns, name) and not plan.among(documents, name) for name in names
        )

    parts = {}
    for name, part in PARTS.items():
        ends = [(outcome(jobs, part), commit, address) for commit, address, jobs in history]
        same = {
            end: address
            for end, commit, address in reversed(ends)
            if end and is_same(part, commit)
        }
        has_part_passed = "success" in same or name == "check" and has_passed
        parts[name] = False if has_part_passed else same.get("failure", True)
    return parts


def trees():
    """The tree of `main`, and those before it since which nothing but documents
    changed."""
    documents = plan.Tree(plan.ROOT).areas["documents"]
    found = set()
    for line in plan.git("log", "--format=%H %T", root=plan.ROOT).splitlines():
        commit, tree = line.split()
        if not all(plan.among(documents, name) for name in changed_since(commit)):
            break
        found.add(tree)
    return found


def main(repository):
    if os.environ["GITHUB_EVENT_NAME"] == "schedule":
        runs = checked.runs(repository, checked.NIGHTLY, "branch=main&status=completed")
        # Two weeks, but one look at each. The job that sums up the checks fails
        # as well in a run that somebody cancelled.
        history = [
            (run["head_sha"], run["html_url"], checked.jobs(repository, run))
            for run in runs[:14]
            if run["conclusion"] != "cancelled"
        ]
        has_passed = checked.passed(repository, trees()) is not None
        parts = due(plan.Tree(plan.ROOT), history, has_passed)
    else:
        parts = dict.fromkeys(PARTS, True)
    failed = []
    for name, is_due in parts.items():
        if is_due in (True, False):
            print(f"{name}: {'due' if is_due else 'nothing new'}")
        else:
            print(f"{name}: nothing new since it failed in {is_due}")
            failed.append(f"{PARTS[name]['jobs'].strip()} in {is_due}")
    with open(os.environ["GITHUB_OUTPUT"], "a") as file:
        for name, is_due in parts.items():
            print(f"{name}={json.dumps(is_due is True)}", file=file)
        print(f"failed={', '.join(failed)}", file=file)


if __name__ == "__main__":
    main(*sys.argv[1:])
