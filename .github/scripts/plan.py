#!/usr/bin/env python3
"""plan.py [BASE | passed | filters]: says which checks a run of `check` needs, as
the outputs of a job. Outside of a run it prints what a pull request of the files
here would have in one, compared with BASE or `origin/main`.

A pull request gets the host tests of the crates that it changes and of all that
depends on them, and the boots that crates/xtask/src/test/areas.toml gives for
its files. A nightly run, a pull request that raises the version, and one with
the label `whole` get everything, as does a file that no area has. One that
changes nothing but documents boots nothing.

The commit of a pull request is the merge into its base, so what changed is the
difference to its first parent. The outputs:

level   `documents`, `pull request` or `whole`
jobs    the ids of the jobs that the run needs
host    the parts of the host tests, each with the names of its tests
boots   for each architecture `boots`, the jobs that boot, with the options of
        `cargo xtask test`, and `builds`, the one that compiles for them, or two
        if a boot changes to a second kernel, with those of `cargo xtask
        products`. `ktest` and `ktest_builds` have the same for the boots whose
        kernel has its own tests in it

`passed` looks at the results of the jobs in NEEDS, the `needs` of a job, and
fails unless each one that the plan asks for has passed. `filters` prints what
any plan may ask `cargo xtask test` for, which a test of xtask holds against the
catalog. See docs/testing.md."""

import fnmatch
import functools
import json
import math
import os
import pathlib
import re
import subprocess
import sys
import tomllib

ROOT = pathlib.Path(__file__).parents[2]
AREAS = "crates/xtask/src/test/areas.toml"
SECONDS = "crates/xtask/src/test/seconds.txt"
WORKSPACES = [
    ".",
    "userspace/init",
    "userspace/tests",
    "userspace/tests/rust",
    "userspace/translator",
]
DOCUMENTS, PULL_REQUEST, WHOLE = "documents", "pull request", "whole"
LABEL = "whole"
# The host tests of all other crates are in no workspace that `cargo xtask host`
# has, or the crates are only ever built for a machine that boots.
HOST_TESTED = (".", "userspace/init")
BOOTED = ("kernel", "loader")
# What the part `services` of the host tests has a test for, beside scripts.
SERVICES = ("init", "service-script", "vfs")
# Machines at once on a runner. Each has four CPUs, as many as the runner. With
# a fourth emulated one a job ends an eighth sooner, but each takes up to a sixth
# longer, which its tests have to spare in their limits.
MACHINES = {"x86_64": 4, "aarch64": 3}
# For how many seconds a job has them run, and the most jobs that boot. GitHub
# runs 40 jobs at once for all that an account has, so beyond these the jobs
# take longer.
LIMITS = {DOCUMENTS: 150, PULL_REQUEST: 120, WHOLE: 260}
MOST = {DOCUMENTS: 8, PULL_REQUEST: 8, WHOLE: 16}
# For a filter that no test in the table of seconds has.
NEW = 2
# Tests whose file is shared by more than these run as the whole suite.
MANY = 40
# The lists of the areas: the architecture and the kernel that each is for.
RUNS = {
    "x86_64": ("x86_64", "epitaph"),
    "aarch64": ("aarch64", "epitaph"),
    "linux": ("x86_64", "linux"),
}
# The suites that a machine with one CPU boots as well, but for the scripts of
# the console, some of which have no other machine.
ONE_CPU = ("console::", "user::")
# How often a test may take the time that it has. aarch64 is emulated, and one
# runner may take two and a half times as long for it as another.
SCALES = {"x86_64": 2, "aarch64": 6}


def covers(pattern, path):
    if pattern.endswith("/"):
        pattern += "*"
    return fnmatch.fnmatchcase(path, pattern)


def among(patterns, path):
    """Whether a list of paths has this one, and no `!` takes it out."""
    out = [p[1:] for p in patterns if p.startswith("!")]
    return any(covers(p, path) for p in patterns if p[0] != "!") and not any(
        covers(p, path) for p in out
    )


def matches(name, wanted):
    """Whether the segments of a filter are in a row in a name, as xtask has it."""
    return f"::{wanted}::" in f"::{name}::"


class Tree:
    """The files of a commit that is checked out at `root`."""

    def __init__(self, root):
        self.root = pathlib.Path(root).resolve()
        self.areas = tomllib.loads(self.read(AREAS))
        self.crates = self.find_crates()
        self.names = {crate["name"]: at for at, crate in self.crates.items()}
        # The crates of each area, with all that they are built from.
        self.reach = {
            name: set().union(*(self.built_from(top) for top in area.get("crates", [])))
            for name, area in self.areas["area"].items()
        }

    def read(self, path):
        return (self.root / path).read_text()

    def find_crates(self):
        """The crates of all workspaces by their directories, each with the
        directories of those that it is built from, and that its tests are."""
        crates = {}
        for workspace in WORKSPACES:
            top = tomllib.loads(self.read(f"{workspace}/Cargo.toml"))
            shared = top.get("workspace", {}).get("dependencies", {})
            members = top.get("workspace", {}).get("members", [])
            for member in members + ["."] * ("package" in top):
                at = os.path.normpath(f"{workspace}/{member}")
                manifest = top if member == "." else tomllib.loads(self.read(f"{at}/Cargo.toml"))
                parts = [manifest, *manifest.get("target", {}).values()]
                find = lambda kinds: {
                    os.path.normpath(os.path.join(base, entry["path"]))
                    for part in parts
                    for kind in kinds
                    for name, entry in part.get(kind, {}).items()
                    for base, entry in [
                        (workspace, shared[name])
                        if isinstance(entry, dict) and entry.get("workspace")
                        else (at, entry)
                    ]
                    if isinstance(entry, dict) and "path" in entry
                }
                name = manifest["package"]["name"]
                crates[at] = {
                    "name": name,
                    "tests": workspace in HOST_TESTED and name not in BOOTED,
                    "built": find(["dependencies", "build-dependencies"]),
                    "tested": find(["dev-dependencies"]),
                }
        return crates

    def built_from(self, top):
        """A crate and all that it is built from."""
        found, left = set(), [top]
        while left:
            at = left.pop()
            if at not in found:
                found.add(at)
                left.extend(self.crates[at]["built"])
        return found

    def depend_on(self, changed):
        """The crates that changed, and all whose tests are built from them."""
        found, left = set(), set(changed)
        while left:
            found |= left
            left = {
                at
                for at, crate in self.crates.items()
                if at not in found and (crate["built"] | crate["tested"]) & found
            }
        return found

    def crate_of(self, path):
        for parent in pathlib.PurePath(path).parents:
            if str(parent) in self.crates:
                return str(parent)
        return None

    @functools.cache
    def readers(self):
        """The crates that read a file outside of their own directories, by the
        path: what they include, and what the areas say."""
        found = {}
        for at, paths in self.areas["reads"].items():
            for path in paths:
                found.setdefault(path, set()).add(at)
        for source in git("ls-files", "-z", "*.rs", root=self.root).split("\0"):
            at = self.crate_of(source)
            if not at or not (self.root / source).is_file():
                continue
            for path in re.findall(r'"/?((?:\.\./)+[^"\\{}]+)"', self.read(source)):
                for base in (os.path.dirname(source), at):
                    file = os.path.normpath(os.path.join(base, path))
                    if (self.root / file).is_file() and self.crate_of(file) != at:
                        found.setdefault(file, set()).add(at)
        return found

    def areas_of(self, path):
        """The areas that a file is in, by its path or by its crate. A `!` takes
        it out of either."""
        crate = self.crate_of(path)

        def has(name, area):
            every = ["*"] if crate in self.reach[name] else []
            return among(area.get("paths", []) + every, path)

        return [name for name, area in self.areas["area"].items() if has(name, area)]

    def tests_of(self, path):
        """The tests that a file of the tests is, as filters."""
        for pattern, names in self.areas["tests"].items():
            if "{}" not in pattern:
                if covers(pattern, path):
                    return names
                continue
            before, after = pattern.split("{}")
            stem = path[len(before) : len(path) - len(after)]
            if path == f"{before}{stem}{after}" and stem and "/" not in stem:
                if before == "userspace/tests/cases/src/":
                    return self.tests_with(stem) or names
                # That one boots only for a filter that names it.
                if before == "tests/console/" and self.script(path)[0] == "nixos-login":
                    return ["nixos-login"]
                return [name.replace("{}", stem) for name in names]
        return []

    def tests_with(self, module):
        """The tests that use a module which they share, unless many do. A bench
        judges nothing, so it is one of them only if no other test uses it."""
        cases = self.root / "userspace/tests/cases/src"
        found, left = set(), {module}
        while left:
            found |= left
            word = "|".join(sorted(found))
            used = re.compile(rf"\b(?:crate|super|cases)::(?:\{{[^;]*?\b)?(?:{word})\b")
            left = {
                file.stem for file in cases.glob("*.rs") if used.search(file.read_text())
            } - found - {"lib"}
        used = re.compile(rf"\bcases::(?:\{{[^;]*?\b)?(?:{'|'.join(sorted(found))})\b")
        tests = [
            file.stem
            for file in sorted((cases / "bin").glob("*.rs"))
            if used.search(file.read_text())
        ]
        tests = [test for test in tests if not is_bench(test)] or tests
        return [f"user::{test}" for test in tests] if len(tests) <= MANY else []

    def script(self, path):
        """What a console script boots, and the machines that have it."""
        if not (self.root / path).exists():
            return "", []
        asks = dict(re.findall(r"^(kernel|arch|machine|boot) (\S+)", self.read(path), re.M))
        if "machine" in asks:
            asks["arch"] = "x86_64" if asks["machine"].startswith("q35") else "aarch64"
        if asks["boot"] == "ktest":
            asks["kernel"] = "epitaph"
        return asks["boot"], [
            run
            for run, (arch, kernel) in RUNS.items()
            if asks["boot"] in self.areas["whole"][run]
            and asks.get("kernel", kernel) == kernel
            and asks.get("arch", arch) == arch
        ]

    def on_ktest(self, run):
        """The boots whose kernel has its own tests in it."""
        names = ["ktest", "exception"]
        for path in sorted((self.root / "tests/console").glob("*.expect")):
            boot, runs = self.script(path.relative_to(self.root))
            if boot == "ktest" and run in runs:
                names.append(f"console::{path.stem}")
        return names

    def runs_on(self, name, path):
        """The machines that have a test of this file."""
        suite = name.split("::")[0]
        if suite == "console" or path.startswith("tests/console/"):
            return self.script(path)[1]
        suites = {test.split("::")[0] for tests in self.areas["tests"].values() for test in tests}
        if suite not in suites:
            suite = "disk"
        found = [run for run in RUNS if suite in self.areas["whole"][run]]
        return found or ["x86_64"]


class Seconds:
    """What each test takes, by the machine and the number of its CPUs."""

    def __init__(self, text):
        self.rows = {}
        lines = [line.split() for line in text.splitlines() if not line.startswith("#")]
        for name, *seconds in lines[1:]:
            self.rows[name] = {
                column: int(s) for column, s in zip(lines[0][1:], seconds) if s != "-"
            }

    def of(self, run, wanted, without, benches, cpus):
        """The boots that a selection has: the seconds that each takes, and
        those of what no two jobs can share of it."""
        arch, kernel = RUNS[run]
        column = f"{'linux-' * (kernel == 'linux')}{arch}{'-1cpu' * (cpus == 1)}"
        boots = {}
        left = set(wanted)
        for name, row in self.rows.items():
            suite, _, test = name.partition("::")
            boot = test if suite == "boot" else suite
            names = [name, f"boot::{boot}"] + ["boot::default"] * (suite == "console")
            has = {it for it in wanted if any(matches(n, it) for n in names)}
            left -= has
            if column not in row or not has or any(matches(n, w) for n in names for w in without):
                continue
            if not benches and is_bench(test) and not any(it.endswith(f"::{test}") for it in has):
                continue
            # Those with a machine for each test.
            is_alone = suite in ("crash", "exception", "kexec", "console")
            key = (name if is_alone else boot, column)
            took, largest = boots.get(key, (0, 0))
            # The short tests together have a row, and are many.
            is_one = suite != "boot" or boot == "ktest" or boot.startswith("nixos-")
            one = row[column] if is_one else 0
            boots[key] = (took + row[column], max(largest, one))
        for name in left:
            key = (name.split("::")[0], column)
            took, largest = boots.get(key, (0, 0))
            boots[key] = (took + NEW, max(largest, NEW))
        return boots


def is_bench(test):
    """Whether a test takes times to compare, as xtask has it."""
    return test == "bench" or test.startswith("bench_") or test.endswith("_bench")


def jobs_for(arch, boots, limit):
    """How many jobs end within a limit, and a function that says how long the
    longest of a number of jobs takes. The tests of a boot run one after another,
    but for those that other jobs have."""
    total = sum(took for took, _ in boots.values()) / MACHINES[arch]
    chain = max((took for took, _ in boots.values()), default=0)
    largest = max((one for _, one in boots.values()), default=0)
    long = lambda jobs: max(total / jobs, chain / jobs, largest)
    goal = max(limit, largest)
    jobs = 1
    while long(jobs) > goal:
        jobs += 1
    return jobs, long


def relocked(old, new):
    """The local packages of a lockfile that are built from other packages of
    the registry than they were."""

    def outside(lock):
        packages = {}
        for package in tomllib.loads(lock).get("package", []):
            packages.setdefault(package["name"], []).append(package)
        found = {}
        for name, [package, *_] in packages.items():
            if "source" in package:
                continue
            seen, left = set(), [name]
            while left:
                at = left.pop()
                if at not in seen:
                    seen.add(at)
                    for package in packages.get(at, []):
                        left.extend(d.split()[0] for d in package.get("dependencies", []))
            found[name] = {
                (p["name"], p["version"], p.get("checksum"))
                for at in seen
                for p in packages.get(at, [])
                if "source" in p
            }
        return found

    before = outside(old)
    return {name for name, uses in outside(new).items() if uses != before.get(name, uses)}


def settings(manifest):
    """What the manifest of a workspace says beside its members, their paths
    and the version of the project."""
    top = tomllib.loads(manifest)
    workspace = top.get("workspace", {})
    workspace.pop("members", None)
    workspace.pop("exclude", None)
    workspace.get("package", {}).pop("version", None)
    dependencies = workspace.get("dependencies", {})
    workspace["dependencies"] = {
        name: entry
        for name, entry in dependencies.items()
        if not (isinstance(entry, dict) and "path" in entry)
    }
    return top


def version(manifest):
    return tomllib.loads(manifest)["workspace"]["package"]["version"]


class Plan:
    def __init__(self, level, why):
        self.level = level
        self.why = [why]
        self.crates = set()
        self.scripts = []
        self.boots = {run: {} for run in RUNS}
        # On a machine with one CPU.
        self.one_cpu = {run: {} for run in RUNS}
        self.jobs = set()

    def boot(self, run, names):
        self.boots[run].update(dict.fromkeys(names))

    def boot_one_cpu(self, run, names):
        self.one_cpu[run].update(dict.fromkeys(names))


def choose(tree, changed, before, is_pull_request, labels=()):
    """The checks for the files that changed. `before` gives the text of one as
    it was, or None."""
    if not is_pull_request:
        return whole(tree, "this is no pull request")
    if LABEL in labels:
        return whole(tree, f"the pull request has the label `{LABEL}`")
    table = tree.areas
    locked = set()
    left = []
    for path in changed:
        name = path.rpartition("/")[2]
        if name in ("Cargo.toml", "Cargo.lock") and os.path.dirname(path) in WORKSPACES + [""]:
            old, new = before(path), tree.read(path) if (tree.root / path).exists() else ""
            if not new:
                return whole(tree, f"{path} is gone")
            if path == "Cargo.toml" and old and version(old) != version(new):
                return whole(tree, "the version of the project is another")
            if old and name == "Cargo.lock":
                locked |= {tree.names[n] for n in relocked(old, new) if n in tree.names}
                continue
            if old and "workspace" in tomllib.loads(new) and settings(old) == settings(new):
                continue
            if path == "Cargo.toml":
                return whole(tree, "Cargo.toml has other settings for all crates")
        left.append(path)
    for path in left:
        if among(table["everything"], path):
            return whole(tree, f"every boot hangs on {path}")
    if all(among(table["documents"], path) for path in changed):
        plan = Plan(DOCUMENTS, "nothing but documents changed")
    else:
        plan = Plan(PULL_REQUEST, f"{len(changed)} files changed")
    readers = tree.readers()
    crates = set(locked)
    for path in left:
        crates |= {at for by, ats in readers.items() if covers(by, path) for at in ats}
        if among(table["documents"], path):
            continue
        crate = tree.crate_of(path)
        if crate:
            crates.add(crate)
        if among(table["host"], path):
            continue
        tests = tree.tests_of(path)
        if (tree.root / path).exists():
            for name in tests:
                for run in tree.runs_on(name, path):
                    is_suite = name in table["whole"][run]
                    if run == "aarch64" and is_suite:
                        # On the CPUs of the runner, even if a whole run has it
                        # emulated and nowhere else.
                        run = "x86_64"
                    if run == "aarch64" and is_bench(name.rpartition("::")[2]):
                        # Its times say nothing of a machine that is emulated.
                        continue
                    plan.boot(run, [name])
                    if name.startswith(ONE_CPU) and not is_suite:
                        plan.boot_one_cpu(run, [name])
        areas = tree.areas_of(path)
        if not tests and not areas:
            return whole(tree, f"no area has {path}")
        for name in areas:
            add(plan, name, table["area"][name], table["short"])
    for name, area in table["area"].items():
        if locked & tree.reach[name]:
            add(plan, name, area, table["short"])
    plan.crates = tree.depend_on(crates)
    if plan.level != DOCUMENTS:
        # Its tests look at the lists of tests and at the plan.
        plan.crates.add("crates/xtask")
        plan.jobs.add("lint")
    plan.scripts = [
        script
        for script, paths in table["scripts"].items()
        if any(among(paths, path) for path in changed)
    ]
    return plan


def add(plan, name, area, short):
    if f"area {name}" in plan.why:
        return
    plan.why.append(f"area {name}")
    for run in RUNS:
        for test in area.get(run, []):
            plan.boot(run, short if test == "@short" else [test])
    # Emulated, a machine with one CPU fails by its slowness and by nothing that
    # x86_64 does not find.
    plan.boot_one_cpu("x86_64", area.get("one_cpu", []))
    plan.jobs |= set(area.get("jobs", []))


def whole(tree, why):
    plan = Plan(WHOLE, why)
    for run in RUNS:
        plan.boot(run, tree.areas["whole"][run])
    plan.jobs = {"lint", "rust", "translated-commands"}
    plan.crates = set(tree.crates)
    plan.scripts = list(tree.areas["scripts"])
    return plan


def host(tree, plan):
    """The parts of the host tests, each with what it is to test. Without names
    it tests everything."""
    names = sorted(tree.crates[at]["name"] for at in plan.crates if tree.crates[at]["tests"])
    services = [name for name in names if name in SERVICES] + plan.scripts
    crates = [name for name in names if name not in ("init", "service-script")]
    parts = [("crates", crates), ("services", services)]
    return [
        {"part": part, "names": "" if plan.level == WHOLE else " ".join(its)}
        for part, its in parts
        if its
    ]


def options(arch, wanted, one_cpu, without, benches):
    """The options of `cargo xtask test` for a selection, whose filters are by
    the kernel."""
    first, *other = [kernel for kernel in ("epitaph", "linux") if wanted.get(kernel)]
    return [
        f"--arch {arch}",
        f"--kernel {'both' if other else first}",
        *wanted[first],
        *(f"--on-linux {name}" for kernel in other for name in wanted[kernel]),
        *([] if one_cpu is None else [f"--on-one-cpu {name}" for name in one_cpu] or ["--cpus 4"]),
        *(f"--skip {name}" for name in without),
        *([] if benches else ["--no-benches"]),
    ]


def matrix(tree, plan, seconds):
    """What boots, by the architecture."""
    is_whole = plan.level == WHOLE
    table = tree.areas
    archs, sizes = {}, {}
    for arch, scale in SCALES.items():
        runs = {kernel: run for run, (its, kernel) in RUNS.items() if its == arch}
        wanted = {kernel: list(plan.boots[run]) for kernel, run in runs.items()}
        one_cpu = None if is_whole else list(plan.one_cpu[runs["epitaph"]])
        # Its times say nothing of a machine that is emulated.
        benches = is_whole and arch == "x86_64"
        own = tree.on_ktest(runs["epitaph"])

        def part(name, wanted, one_cpu, others):
            """The options and the boots of one part, which leaves out `others`."""
            has = lambda test: any(
                test.split("::")[0] == it or it == "default" and test.startswith("console::")
                for names in [*wanted.values(), one_cpu or []]
                for it in names
            )
            skip = [test for test in [*table["never"], *others] if has(test)]
            boots = {}
            for kernel, run in runs.items():
                boots |= seconds.of(run, wanted.get(kernel, []), skip, benches, 4)
            alone = wanted["epitaph"] if one_cpu is None else one_cpu
            boots |= seconds.of(runs["epitaph"], alone, skip, benches, 1)
            return options(arch, wanted, one_cpu, skip, benches), boots

        found = archs[arch] = {"builds": [], "boots": [], "ktest_builds": [], "ktest": []}
        ktest = {
            "epitaph": [
                name
                for name in own
                if name in wanted["epitaph"]
                or name.startswith("console::") and "default" in wanted["epitaph"]
            ]
        }
        # With a filter for one CPU alone, the other machines would run it all.
        alone = one_cpu and [name for name in one_cpu if name in own]
        if ktest["epitaph"]:
            chosen, boots = part("ktest", ktest, alone, [])
            found["ktest"].append(entry(arch, f"ktest on {arch}", scale, "-ktest", chosen, boots, 1))
            found["ktest_builds"].append(build("ktest", chosen))
        rest = wanted | {"epitaph": [name for name in wanted["epitaph"] if name not in own]}
        if any(rest.values()):
            alone = one_cpu and [name for name in one_cpu if name not in own]
            others = [name for name in own if name.startswith("console::")]
            if not is_whole:
                others += [name for name in table["named"] if name not in rest["epitaph"]]
            chosen, boots = part("boots", rest, alone, others)
            if any(name.split("::")[0] == "kexec" for name, _ in boots):
                found["builds"].append(build("", [*chosen, "--share rest"]))
                found["builds"].append(build("kexec", [*chosen, "--share second-kernel"]))
            else:
                found["builds"].append(build("", chosen))
            sizes[arch] = (chosen, boots, scale)
    limit = LIMITS[plan.level]
    counts = {arch: jobs_for(arch, boots, limit)[0] for arch, (_, boots, _) in sizes.items()}
    long = {arch: jobs_for(arch, boots, limit)[1] for arch, (_, boots, _) in sizes.items()}
    while sum(counts.values()) > MOST[plan.level]:
        # Where one job less makes the longest one the least longer.
        can = [arch for arch, jobs in counts.items() if jobs > 1]
        counts[min(can, key=lambda arch: long[arch](counts[arch] - 1))] -= 1
    for arch, (chosen, boots, scale) in sizes.items():
        jobs = counts[arch]
        for job in range(1, jobs + 1):
            of = f"{job}/{jobs}"
            name = f"{arch} ({of})" if jobs > 1 else arch
            shard = [f"--shard {of}"] if jobs > 1 else []
            it = entry(arch, name, scale, f"-{job}", chosen + shard, boots, jobs)
            # One of them has a test of the service manager read all units of the
            # NixOS machine as well.
            epitaph = next(run for run, its in RUNS.items() if its == (arch, "epitaph"))
            it["units"] = job == 1 and "nixos" in plan.boots[epitaph]
            archs[arch]["boots"].append(it)
    return {arch: found for arch, found in archs.items() if found["boots"] or found["ktest"]}


def build(kernel, options):
    """A job that compiles a kernel, and what else its options ask for. Two side
    by side on one runner take one and a half times as long as one."""
    return {
        "name": f"build ({kernel})" if kernel else "build",
        "key": f"-{kernel}" if kernel else "",
        "options": " ".join(options),
    }


def entry(arch, name, scale, key, options, boots, jobs):
    """A job that boots, as an entry of a matrix."""
    return {
        "name": name,
        "scale": scale,
        "machines": MACHINES[arch],
        "key": key,
        "options": " ".join(options),
        "seconds": round(jobs_for(arch, boots, 1)[1](jobs)),
    }


def filters(tree):
    """What the plans may ask for, by the machine: all that a whole run has, and
    beside it what an area or a file has."""
    table = tree.areas
    everything = {run: set(table["whole"][run]) for run in RUNS}
    some = {run: set() for run in RUNS}
    for area in table["area"].values():
        for run in RUNS:
            some[run] |= {it for it in area.get(run, []) if it != "@short"}
        some["x86_64"] |= set(area.get("one_cpu", []))
    some["x86_64"] |= {*table["short"], *table["never"]}
    for run in ("x86_64", "aarch64"):
        some[run] |= set(tree.on_ktest(run))
    for path in git("ls-files", "-z", root=tree.root).split("\0"):
        file = tree.root / path
        if file.is_file() and not among(table["host"] + table["documents"], path):
            for name in tree.tests_of(path):
                for run in tree.runs_on(name, path):
                    some[run].add(name)
    return everything, some


def passed(needs):
    """The jobs among the `needs` of a job that did not pass although the plan
    asks for them, or that ended in some other way."""
    needs = dict(needs)
    plan = needs.pop("plan")
    if plan["result"] != "success":
        return ["plan"]
    planned = json.loads(plan["outputs"]["jobs"])
    return [
        name
        for name, job in needs.items()
        if job["result"] != "success" and (job["result"] != "skipped" or name in planned)
    ]


def git(*arguments, root="."):
    command = ["git", "-C", str(root), *arguments]
    return subprocess.run(command, capture_output=True, text=True, check=True).stdout


def summary(plan, parts, boots):
    """What a person sees of the plan."""
    lines = [f"**{plan.level}**: {', '.join(plan.why)}", ""]
    lines += [f"- host tests, {it['part']}: {it['names'] or 'all'}" for it in parts]
    lines += [f"- {job}" for job in sorted(plan.jobs)]
    for arch, found in boots.items():
        for it in found["ktest"]:
            lines.append(f"- {it['name']}, about {it['seconds']} s: `{it['options']}`")
        if found["boots"]:
            jobs, first = len(found["boots"]), found["boots"][0]
            options = first["options"].partition(" --shard ")[0]
            lines.append(f"- {jobs} x {arch}, about {first['seconds']} s: `{options}`")
    return "\n".join(lines) + "\n"


def main(base):
    tree = Tree(ROOT)
    event = os.environ.get("GITHUB_EVENT_NAME", "pull_request")
    is_pull_request = event == "pull_request"
    changed = []
    if "GITHUB_EVENT_NAME" in os.environ:
        base = "HEAD^1"
    else:
        base = git("merge-base", base, "HEAD", root=tree.root).strip()
    if is_pull_request:
        names = git("diff", "--name-only", "--no-renames", "-z", base, root=tree.root)
        changed = [name for name in names.split("\0") if name]

    def before(path):
        try:
            return git("show", f"{base}:{path}", root=tree.root)
        except subprocess.CalledProcessError:
            return None

    labels = os.environ.get("LABELS", "").split(",")
    plan = choose(tree, changed, before, is_pull_request, labels)
    parts = host(tree, plan)
    boots = matrix(tree, plan, Seconds(tree.read(SECONDS)))
    jobs = sorted(plan.jobs | set(boots) | ({"unit"} if parts else set()))
    outputs = {"level": plan.level, "jobs": jobs, "host": parts, "boots": boots}
    text = summary(plan, parts, boots)
    print(text, end="")
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a") as file:
            for name, value in outputs.items():
                print(f"{name}={value if name == 'level' else json.dumps(value)}", file=file)
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as file:
            file.write(text)


if __name__ == "__main__":
    if sys.argv[1:] == ["passed"]:
        failed = passed(json.loads(os.environ["NEEDS"]))
        if failed:
            raise SystemExit(f"these jobs have not passed: {', '.join(failed)}")
    elif sys.argv[1:] == ["filters"]:
        for kind, runs in zip(("whole", "some"), filters(Tree(ROOT))):
            for run, names in runs.items():
                print("\n".join(f"{run} {kind} {name}" for name in sorted(names)))
    elif len(sys.argv) > 2 or sys.argv[1:2] in (["-h"], ["--help"]):
        raise SystemExit(__doc__)
    else:
        main(*sys.argv[1:] or ["origin/main"])
