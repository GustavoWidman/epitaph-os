#!/usr/bin/env python3
"""seconds.py [- | compare] RUN|PATH...: writes how long each test takes, from
the results of runs of `check`, to crates/xtask/src/test/seconds.txt, or with `-`
to the standard output. `compare` prints how far the table is off instead.

A number is a run of GitHub, whose results `gh` fetches. Anything else is a
file that `cargo xtask test --json` wrote, or a directory with such files. A
suite that these runs did not have on some machine keeps its numbers there, and
so does a test that failed."""

import json
import pathlib
import statistics
import subprocess
import sys
import tempfile

TABLE = pathlib.Path(__file__).parents[2] / "crates/xtask/src/test/seconds.txt"
COLUMNS = [
    "x86_64",
    "x86_64-1cpu",
    "aarch64",
    "aarch64-1cpu",
    "linux-x86_64",
    "linux-aarch64",
]
# A test that takes less has no row of its own, and neither has one of a suite
# whose tests only the guest knows, as all of them are always together.
LONG = 2
# What `compare` tells of: a difference of so many seconds that is also so large a
# part of the greater number.
FAR = (5, 1 / 3)
# How many of them, the largest differences.
SHOWN = 20
TOGETHER = ("ktest",)
HEAD = """\
# How many seconds each test takes on a runner of GitHub, beside the machines of
# the other tests. `--shard` and the plan of a run divide the tests by it. The
# row of a boot, as `boot::user`, is for its start and its end, and for those of
# its tests together that take less than two seconds. A test with a boot of its
# own has the seconds of that boot. A test that is not here counts as a short
# one, so nobody has to add it.
# `.github/scripts/seconds.py RUN` writes this file from the results of a run.
"""


def column(result):
    linux = "linux-" if result["kernel"] == "linux" else ""
    return f"{linux}{result['arch']}{'-1cpu' if result['cpus'] == 1 else ''}"


def has_failed(result):
    return result["outcome"] not in ("pass", "xfail", "skip")


def alone(names):
    """The boot of each test that has one for itself, which bears its name. That
    of a suite may be the name of a test elsewhere, and a script of the console
    has it from the boot that it is in."""
    suites = {name.split("::")[0] for name in names}
    boots = {name: f"boot::{name.partition('::')[2]}" for name in names}
    return {
        name: boot
        for name, boot in boots.items()
        if boot in names
        and not name.startswith(("boot::", "console::"))
        and boot.removeprefix("boot::") not in suites
    }


def seconds_of(files):
    """The usual seconds by the test and the column. What failed ended early or
    late. A boot has those that it takes beside its tests, as far as the results
    of one file tell them."""
    found = {}
    for results in files:
        took, failed = {}, {}
        for result in results:
            if result["duration_ms"] is not None and result["outcome"] != "skip":
                key = (result["name"], column(result))
                into = failed if has_failed(result) else took
                into.setdefault(key, []).append(result["duration_ms"] / 1000)
        elsewhere = alone({name for name, _ in [*took, *failed]})
        for (name, where), all_of_it in took.items():
            suite, _, test = name.partition("::")
            tests = [
                statistics.median(seconds)
                for (other, its), seconds in {**failed, **took}.items()
                if its == where
                and other.startswith(f"{test}::")
                and other not in elsewhere
            ]
            if suite == "boot" and tests:
                all_of_it = [max(0, statistics.median(all_of_it) - sum(tests))]
            found.setdefault((name, where), []).extend(all_of_it)
    return {key: statistics.median(seconds) for key, seconds in found.items()}


def table(files):
    """The rows, each a list with a number or None for each column."""
    seconds = seconds_of(files)
    names = {name for name, _ in seconds}
    suites = {name.split("::")[0] for name in names} - {"boot"}
    boots = alone(names)
    rows = {
        # A boot that is for a test alone has no row but that of the test.
        name: [seconds.get((boots.get(name, name), it)) for it in COLUMNS]
        for name in names - set(boots.values()) - {f"boot::{suite}" for suite in suites}
    }
    longs = {
        name: row
        for name, row in rows.items()
        if max(s or 0 for s in row) >= LONG and name.split("::")[0] not in TOGETHER
    }
    for suite in suites:
        short = [row for name, row in rows.items() if name.split("::")[0] == suite and name not in longs]
        sums = [[row[at] for row in short if row[at] is not None] for at in range(len(COLUMNS))]
        start = [seconds.get((f"boot::{suite}", it), 0) for it in COLUMNS]
        if f"boot::{suite}" in names and (any(sums) or any(start)):
            longs[f"boot::{suite}"] = [
                sum(them) + first if them or first else None for them, first in zip(sums, start)
            ]
    return {
        name: [None if s is None else round(s) for s in row]
        for name, row in longs.items()
    }


def read(text):
    rows = {}
    head = None
    for line in text.splitlines():
        if line.startswith("#") or not line.strip():
            continue
        name, *words = line.split()
        if head is None:
            head = words
            continue
        row = dict(zip(head, words))
        rows[name] = [int(row[it]) if row.get(it, "-") != "-" else None for it in COLUMNS]
    return rows


def merged(old, new, names, failed=()):
    """The new rows, with the numbers of the old ones where the runs had no test
    of a suite on a machine at all, as one of a few suites has not, and for the
    tests that `failed`."""
    had = {(name.split("::")[0], it) for name, it in names}
    rows = {}
    for name in sorted(old.keys() | new.keys()):
        suite, _, rest = name.partition("::")
        suite = rest if suite == "boot" else suite
        row = [
            before
            if fresh is None and ((suite, it) not in had or (name, it) in failed)
            else fresh
            for it, fresh, before in zip(
                COLUMNS, new.get(name, [None] * 6), old.get(name, [None] * 6)
            )
        ]
        if any(row):
            rows[name] = row
    return rows


def write(rows):
    width = max(map(len, rows))
    lines = [f"{'test':{width}} {' '.join(COLUMNS)}"]
    for name, row in sorted(rows.items()):
        cells = (f"{'-' if s is None else s:>{len(it)}}" for it, s in zip(COLUMNS, row))
        lines.append(f"{name:{width}} {' '.join(cells)}")
    return HEAD + "\n".join(lines) + "\n"


def compared(old, new):
    """What a person has to see of the difference between two tables: the sums, and
    the tests that are far off."""
    lines = ["| Machine | Seconds in the table | in this run |", "| --- | --- | --- |"]
    far = []
    for at, where in enumerate(COLUMNS):
        both = {
            name: ((old.get(name) or [None] * 6)[at] or 0, (new.get(name) or [None] * 6)[at] or 0)
            for name in old.keys() | new.keys()
        }
        sums = [sum(seconds) for seconds in zip(*both.values())]
        if sums and any(sums):
            lines.append(f"| {where} | {sums[0]} | {sums[1]} |")
        far += [
            (abs(was - is_), f"| {name} | {where} | {was} | {is_} |")
            for name, (was, is_) in both.items()
            if abs(was - is_) >= max(FAR[0], FAR[1] * max(was, is_))
        ]
    if far:
        shown = [line for _, line in sorted(far, key=lambda it: (-it[0], it[1]))[:SHOWN]]
        lines += ["", f"{len(far)} tests are far off, among them:"]
        lines += ["", "| Test | Machine | In the table | in this run |", "| --- | --- | --- | --- |"]
        lines += shown
    return "\n".join(lines) + "\n"


def results(sources):
    """The results of each file."""
    for source in sources:
        if source.isdecimal():
            with tempfile.TemporaryDirectory() as into:
                command = ["gh", "run", "download", source, "--dir", into]
                subprocess.run([*command, "--pattern", "test-logs-*"], check=True)
                yield from results([into])
            continue
        path = pathlib.Path(source)
        for file in sorted(path.rglob("test-results.json")) if path.is_dir() else [path]:
            yield json.loads(file.read_text())


def main(sources):
    action = sources[0] if sources[:1] in (["-"], ["compare"]) else None
    found = list(results(sources[action is not None :]))
    every = [result for results in found for result in results]
    names = {(result["name"], column(result)) for result in every}
    failed = {(result["name"], column(result)) for result in every if has_failed(result)}
    if not names:
        raise SystemExit(__doc__)
    old = read(TABLE.read_text()) if TABLE.exists() else {}
    new = merged(old, table(found), names, failed)
    if action == "compare":
        print(compared(old, new), end="")
    elif action:
        print(write(new), end="")
    else:
        TABLE.write_text(write(new))


if __name__ == "__main__":
    main(sys.argv[1:])
