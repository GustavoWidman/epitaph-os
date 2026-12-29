#!/usr/bin/env python3
"""nightly.py REPOSITORY COMMIT TREE: says which parts of the nightly run are due
for a commit of `main`, as outputs of a job.

The checks are due unless a whole run of them has passed for the tree, wherever
it ran. Each other part is due if a file that it looks at has changed since the
last commit for which it passed, so one that fails comes again each night. A run
that somebody starts by hand has every part."""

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


def last_passed(history, part):
    """The newest commit for which all jobs of a part passed."""
    for commit, jobs in history:
        ends = [end for name, end in jobs.items() if name.startswith(part["jobs"])]
        if ends and all(end == "success" for end in ends):
            return commit
    return None


def changed_since(commit):
    """The files that changed since a commit, None if nobody can tell."""
    try:
        names = plan.git("diff", "--name-only", "--no-renames", "-z", commit, "HEAD", root=plan.ROOT)
    except subprocess.CalledProcessError:
        return None
    return [name for name in names.split("\0") if name]


def due(tree, history, has_passed, changed=changed_since):
    parts = {"check": not has_passed}
    for name, part in PARTS.items():
        commit = last_passed(history, part)
        files_since = changed(commit) if commit else None
        patterns = files(tree, part)
        parts[name] = files_since is None or any(
            plan.among(patterns, path) for path in files_since
        )
    return parts


def main(repository, _commit, tree):
    if os.environ["GITHUB_EVENT_NAME"] == "schedule":
        runs = checked.runs(repository, checked.NIGHTLY, "branch=main&status=completed")
        # Two weeks, but one look at each.
        history = ((run["head_sha"], checked.jobs(repository, run)) for run in runs[:14])
        parts = due(plan.Tree(plan.ROOT), list(history), checked.passed(repository, tree))
    else:
        parts = dict.fromkeys(["check", *PARTS], True)
    for name, is_due in parts.items():
        print(f"{name}: {'due' if is_due else 'nothing new'}")
    with open(os.environ["GITHUB_OUTPUT"], "a") as file:
        for name, is_due in parts.items():
            print(f"{name}={json.dumps(is_due)}", file=file)


if __name__ == "__main__":
    main(*sys.argv[1:])
