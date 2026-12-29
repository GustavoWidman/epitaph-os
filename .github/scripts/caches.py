#!/usr/bin/env python3
"""caches.py REPOSITORY: says which entries of GitHub's cache `main` makes again
for the jobs of pull requests, as outputs of a job. .github/caches.toml has the
list of them.

The key of a build of crates ends in the commit that it is from. A crate is stale
if it changed since then, or anything that it is built from: a pull request
compiles it again although it does not touch it. After a merge a build is
replaced if the stale crates have the share of all lines of code that the list
gives. The kernel does not count, as each job compiles it anyway. What the
compiler knows of the kernel has entries of its own, which are replaced once as
many lines are others as the list gives, or once cargo takes the kernel for
another crate. The night replaces every build with a crate that changed. One that
is missing, or from before a change to the compiler, helps nobody and is always
made, and so is everything in a run that somebody starts by hand.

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


def identity(manifest):
    """What cargo makes the identity of a crate from, and of all that is built
    from it, as far as the crate's own manifest says it."""
    top = tomllib.loads(manifest)
    parts = ("features", "dependencies", "build-dependencies", "target")
    return [top["package"].get("version"), *(top.get(part) for part in parts)]


def is_another_kernel(tree, changed, was):
    """Whether cargo takes the kernel for another crate after a change, of which
    the compiler knows nothing. It does if any crate that the kernel is built from
    has another version, other features or other dependencies."""
    its = tree.built_from(KERNEL)

    def shared(manifest):
        entries = tomllib.loads(manifest)["workspace"].get("dependencies", {})
        return {
            name: entry
            for name, entry in entries.items()
            if isinstance(entry, dict) and entry.get("path") in its
        }

    for path in changed:
        directory, _, name = path.rpartition("/")
        if path == "Cargo.lock":
            if tree.crates[KERNEL]["name"] in plan.relocked(was(path), tree.read(path)):
                return True
        elif path == "Cargo.toml":
            if shared(was(path)) != shared(tree.read(path)):
                return True
        elif name == "Cargo.toml" and directory in its:
            old = was(path)
            if not old or identity(old) != identity(tree.read(path)):
                return True
    return False


def stale_lines(tree, changed, was):
    """How many lines of the kernel, and of the crates that it is built from, are
    others after a change, which has the number by the file. None if nothing that
    the compiler knew is of use."""
    if changed_crates(tree, changed, was) is None or is_another_kernel(tree, changed, was):
        return None
    its = tree.built_from(KERNEL)
    left_out = tree.areas["documents"] + tree.areas["host"]
    return sum(
        lines
        for path, lines in changed.items()
        if tree.crate_of(path) in its and not plan.among(left_out, path)
    )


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


def behind(tree, kind, prefix, keys, since):
    """What the list has of a kind of entry, by the name, each with the files that
    changed since the commit of the newest one, and what `was` there. The files
    are None if there is no entry, or if it was made in another way."""
    for name, table in tomllib.loads(tree.read(CACHES))[kind].items():
        start = f"{prefix}-{name}-{architecture(table['runner'])}."
        key = next((key for key in keys if key.startswith(start)), None)
        changed, was = since(key.rpartition("-")[2]) if key else (None, None)
        if changed is not None:
            old = tomllib.loads(was(CACHES) or "").get(kind, {}).get(name, table)
            if any(old.get(it) != table.get(it) for it in ("runner", "shell", "build")):
                changed = None
        yield name, table, changed, was


def builds(tree, keys, event, since):
    """The builds to make, as the matrix of caches.yml has them, and how much of
    each is stale. `since` gives the files that changed since a commit, with the
    number of lines, or None, and what `was` is there."""
    lines = lines_of(tree)
    found, shares = [], {}
    for name, table, changed, was in behind(tree, "builds", "cargo", keys, since):
        share = 1 if changed is None else stale_share(tree, lines, changed, was)
        shares[name] = share
        if is_due(event, share, table.get("share")):
            entry = {it: table[it] for it in ("runner", "build")}
            found.append({"cache": name, "shell": table.get("shell", "ci")} | entry)
    return found, shares


def kernels(tree, keys, event, since):
    """The same for what the compiler knows of the kernels, with the number of
    lines that are others, or None."""
    found, stale = [], {}
    for name, table, changed, was in behind(tree, "kernels", "kernel", keys, since):
        lines = None if changed is None else stale_lines(tree, changed, was)
        stale[name] = lines
        limit = 1 if event == "schedule" else table["lines"]
        if event == "workflow_dispatch" or lines is None or lines >= limit:
            entry = {it: table[it] for it in ("runner", "build")}
            found.append({"kernel": name, "shell": "ci"} | entry)
    return found, stale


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

    text = git("diff", "--numstat", "--no-renames", "-z", commit, "HEAD")
    changed = None if text is None else {}
    for line in (text or "").split("\0")[:-1]:
        added, removed, path = line.split("\t", 2)
        # Of a binary file git says `-`.
        changed[path] = sum(int(it) for it in (added, removed) if it != "-")
    return changed, lambda path: git("show", f"{commit}:{path}")


def main(repository):
    tree = plan.Tree(plan.ROOT)
    event = os.environ["GITHUB_EVENT_NAME"]
    keys = entries(repository)
    digest = [plan.ROOT / ".github/actions/setup/packages", "digest"]
    packages = subprocess.run(digest, cwd=plan.ROOT, stdout=subprocess.PIPE, text=True, check=True)
    digests = {"shells": os.environ["SHELLS"], "packages": packages.stdout.strip()}
    due, shares = builds(tree, keys, event, since)
    states, stale = kernels(tree, keys, event, since)
    outputs = {"builds": due + states, "shells": shells(tree, keys, event, digests)}
    names = {it["cache"] for it in due}
    text = [
        f"- {name}: {'as it is' if share is None else f'{share:.0%} stale'}"
        f"{', made again' if name in names else ''}"
        for name, share in shares.items()
    ]
    names = {it["kernel"] for it in states}
    text += [
        f"- kernels of {name}: {'all' if lines is None else lines} lines are others"
        f"{', made again' if name in names else ''}"
        for name, lines in stale.items()
    ]
    text += [f"- {it['shell']} on {it['runner']}, made again" for it in outputs["shells"]]
    print("\n".join(text))
    with open(os.environ["GITHUB_OUTPUT"], "a") as file:
        for name, value in outputs.items():
            print(f"{name}={json.dumps(value)}", file=file)
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as file:
        print("\n".join(text), file=file)


if __name__ == "__main__":
    main(*sys.argv[1:])
