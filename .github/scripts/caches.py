#!/usr/bin/env python3
"""caches.py REPOSITORY: says which entries of GitHub's cache `main` makes again
for the jobs of pull requests, as outputs of a job. .github/caches.toml has the
list of them.

The key of a build of crates ends in the commit that it is from. A crate is stale
if it changed since then, or anything that it is built from: a pull request
compiles it again although it does not touch it. After a merge a build is
replaced if the stale crates have the share of all lines of code that the list
gives. The kernel does not count, as each job compiles it anyway. The night
replaces every build with a crate that changed. One that is missing, or from
before a change to the compiler, helps nobody and is always made, and so is
everything in a run that somebody starts by hand.

A dev shell is made if there is none for the files that it comes from."""

import json
import os
import subprocess
import sys
import tomllib

import checked
import plan

CACHES = ".github/caches.toml"
KERNEL = "crates/kernel"
# Another compiler, other options for all crates, or another way to keep them.
EVERYTHING = [
    ".cargo/",
    ".github/actions/save/action.yml",
    ".github/actions/setup/action.yml",
    ".github/actions/setup/sources",
    ".github/workflows/caches.yml",
    "flake.lock",
    "flake.nix",
]


def changed_crates(tree, changed, was):
    """The crates with a file that changed, and those of them where more than
    their own tests are built from it. None if all crates are built otherwise.
    `was` gives the text of a file as it was, or None."""
    crates, code = set(), set()
    readers = tree.readers()
    for path in changed:
        directory, _, name = path.rpartition("/")
        if plan.among(EVERYTHING, path):
            return None
        if plan.among(tree.areas["documents"], path):
            continue
        its = readers.get(path, set()) | {tree.crate_of(path)} - {None}
        if name in ("Cargo.toml", "Cargo.lock") and (directory or ".") in plan.WORKSPACES:
            old, new = was(path), tree.read(path) if (tree.root / path).exists() else None
            if not old or not new:
                return None
            if name == "Cargo.lock":
                its = {tree.names[it] for it in plan.relocked(old, new) if it in tree.names}
            elif "workspace" in tomllib.loads(new) and plan.settings(old) != plan.settings(new):
                if not directory:
                    return None
                its |= {at for at in tree.crates if f"{at}/".startswith(f"{directory}/")}
        crates |= its
        if not plan.among(tree.areas["host"], path):
            code |= its
    return crates - {KERNEL}, code - {KERNEL}


def lines_of(tree):
    """The lines of code in each crate but the kernel, without its tests."""
    lines = dict.fromkeys(tree.crates, 0)
    for path in plan.git("ls-files", "-z", "*.rs", root=tree.root).split("\0"):
        crate = tree.crate_of(path)
        if crate and (tree.root / path).is_file() and not plan.among(tree.areas["host"], path):
            lines[crate] += tree.read(path).count("\n")
    del lines[KERNEL]
    return lines


def stale_share(tree, lines, changed, was):
    """The share of the code that is stale after a change to some files, None if
    no crate changed."""
    found = changed_crates(tree, changed, was)
    if found is None:
        return 1
    crates, code = found
    if not crates:
        return None
    stale = [at for at in lines if tree.built_from(at) & code]
    return sum(lines[at] for at in stale) / sum(lines.values())


def is_due(event, share, limit):
    """Whether to replace a build of which a share is stale, and a merge does so
    from a limit on, or never if that is None."""
    if event == "workflow_dispatch" or share == 1:
        return True
    if share is None:
        return False
    return event == "schedule" or limit is not None and share >= limit


def architecture(runner):
    """The name of a runner's architecture in the keys."""
    return "ARM64" if runner.endswith("-arm") else "X64"


def builds(tree, keys, event, since):
    """The builds to make, as the matrix of caches.yml has them, and how much of
    each is stale. `since` gives the files that changed since a commit, or None,
    and what `was` is there."""
    lines = lines_of(tree)
    found, shares = [], {}
    for name, table in tomllib.loads(tree.read(CACHES))["builds"].items():
        prefix = f"cargo-{name}-{architecture(table['runner'])}."
        key = next((key for key in keys if key.startswith(prefix)), None)
        changed, was = since(key.rpartition("-")[2]) if key else (None, None)
        share = 1
        if changed is not None:
            old = tomllib.loads(was(CACHES) or "").get("builds", {}).get(name, table)
            if all(old.get(it) == table.get(it) for it in ("runner", "shell", "build")):
                share = stale_share(tree, lines, changed, was)
        shares[name] = share
        if is_due(event, share, table.get("share")):
            entry = {it: table[it] for it in ("runner", "build")}
            found.append({"cache": name, "shell": table.get("shell", "ci")} | entry)
    return found, shares


def shells(tree, keys, event, digests):
    """The dev shells to make. `digests` has the second part of the keys, for the
    shells and for the packages of the flake."""
    found = []
    for name, runners in tomllib.loads(tree.read(CACHES))["shells"].items():
        for runner in runners:
            arch = architecture(runner)
            wanted = {f"shell-{name}-{arch}.{digests['shells']}"}
            if name == "ci-boot":
                wanted.add(f"packages-{arch}.{digests['packages']}")
            if event == "workflow_dispatch" or not wanted <= set(keys):
                found.append({"shell": name, "runner": runner})
    return found


def entries(repository):
    """The keys of what `main` keeps, the newest first."""
    path = f"repos/{repository}/actions/caches?per_page=100&ref=refs/heads/main"
    query = ".actions_caches[] | [.created_at, .key] | @tsv"
    lines = checked.gh("api", "--paginate", "--jq", query, path).splitlines()
    return [line.split("\t")[1] for line in sorted(lines, reverse=True)]


def since(commit):
    def git(*arguments):
        try:
            return plan.git(*arguments, root=plan.ROOT)
        except subprocess.CalledProcessError:
            return None

    names = git("diff", "--name-only", "--no-renames", "-z", commit, "HEAD")
    changed = None if names is None else [name for name in names.split("\0") if name]
    return changed, lambda path: git("show", f"{commit}:{path}")


def main(repository):
    tree = plan.Tree(plan.ROOT)
    event = os.environ["GITHUB_EVENT_NAME"]
    keys = entries(repository)
    digest = [plan.ROOT / ".github/actions/setup/packages", "digest"]
    packages = subprocess.run(digest, cwd=plan.ROOT, stdout=subprocess.PIPE, text=True, check=True)
    digests = {"shells": os.environ["SHELLS"], "packages": packages.stdout.strip()}
    due, shares = builds(tree, keys, event, since)
    outputs = {"builds": due, "shells": shells(tree, keys, event, digests)}
    names = {it["cache"] for it in due}
    text = [
        f"- {name}: {'as it is' if share is None else f'{share:.0%} stale'}"
        f"{', made again' if name in names else ''}"
        for name, share in shares.items()
    ] + [f"- {it['shell']} on {it['runner']}, made again" for it in outputs["shells"]]
    print("\n".join(text))
    with open(os.environ["GITHUB_OUTPUT"], "a") as file:
        for name, value in outputs.items():
            print(f"{name}={json.dumps(value)}", file=file)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as file:
        print("\n".join(text), file=file)


if __name__ == "__main__":
    main(*sys.argv[1:])
