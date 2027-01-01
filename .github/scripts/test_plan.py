"""Check what the plan of a run has booted and tested for a change, and which
caches `main` fills for it, with the crates and the areas of the repository as
they are."""

import json
import pathlib
import re
import tomllib
import unittest

import caches
import plan

TREE = plan.Tree(plan.ROOT)
SECONDS = plan.Seconds(TREE.read(plan.SECONDS))
KEPT = tomllib.loads(TREE.read(caches.CACHES))
LINES = caches.lines_of(TREE)


def choose(*changed, before=None, labels=()):
    was = lambda path: (before or {}).get(path)
    return plan.choose(TREE, list(changed), was, True, labels)


def boots(chosen):
    return plan.matrix(TREE, chosen, SECONDS)


def options_of(arch):
    """What all of the boots of an architecture have."""
    options = {it["options"].partition(" --shard ")[0] for it in arch["boots"]}
    return options.pop() if len(options) == 1 else options


def names(chosen):
    return {it["part"]: it["names"].split() for it in plan.host(TREE, chosen)}


class Areas(unittest.TestCase):
    def test_every_file_is_known(self):
        lists = [TREE.areas[name] for name in ("documents", "host", "everything")]
        unknown = [
            path
            for path in plan.git("ls-files", "-z", root=TREE.root).split("\0")
            if path
            and path not in ("Cargo.toml", "Cargo.lock")
            and not any(plan.among(patterns, path) for patterns in lists)
            and not TREE.tests_of(path)
            and not TREE.areas_of(path)
        ]
        self.assertEqual(unknown, [], "add them to a list or an area of areas.toml")

    def test_every_script_with_tests_runs(self):
        host = TREE.read("crates/xtask/src/commands/host.rs")
        listed = re.search(r"const PYTHON[^=]*= \[(.*?)\];", host, re.S)[1]
        self.assertEqual(sorted(re.findall(r'"(.*?)"', listed)), sorted(TREE.areas["scripts"]))


    def test_the_jobs_of_the_plan_are_those_of_the_checks(self):
        text = TREE.read(".github/workflows/check.yml").split("\njobs:\n")[1]
        jobs = set(re.findall(r"^  ([\w-]+):$", text, re.M))
        needs = re.findall(r"^    needs: \[plan, (.*?)\]$", text, re.M)
        planned = {job for its in needs[:2] for job in its.split(", ")}
        self.assertEqual(planned, jobs - {"plan", "host", "qemu", "whole"})
        chosen = plan.choose(TREE, [], None, False)
        self.assertEqual(planned, chosen.jobs | set(boots(chosen)) | {"unit"})


class Choice(unittest.TestCase):
    def assert_whole(self, why, chosen):
        self.assertEqual(chosen.level, plan.WHOLE)
        self.assertIn(why, chosen.why[0])
        self.assertEqual({it["names"] for it in plan.host(TREE, chosen)}, {""})

    def test_what_needs_a_whole_run(self):
        for path in (
            "flake.lock",
            ".github/workflows/check.yml",
            ".github/actions/setup/action.yml",
            "somewhere/new.rs",
        ):
            with self.subTest(path):
                self.assert_whole(path, choose("docs/testing.md", path))
        self.assert_whole("label", choose("readme.md", labels=["no-release", "whole"]))
        self.assert_whole("no pull request", plan.choose(TREE, [], None, False))

    def test_a_version_that_rises_needs_a_whole_run(self):
        now = TREE.read("Cargo.toml")
        version = plan.version(now)
        before = {"Cargo.toml": now.replace(f'version = "{version}"', 'version = "0.0.1"')}
        self.assert_whole("version", choose("Cargo.toml", "Cargo.lock", before=before))

    def test_documents_boot_nothing(self):
        chosen = choose("docs/architecture.md", "LICENSE-MIT")
        self.assertEqual((chosen.level, chosen.jobs, boots(chosen)), (plan.DOCUMENTS, set(), {}))
        self.assertEqual(plan.host(TREE, chosen), [])
        # A test of xtask compares its tables with the numbers.
        self.assertEqual(names(choose("docs/performance.md")), {"crates": ["xtask"]})

    def test_what_only_host_tests_read_boots_nothing(self):
        chosen = choose("crates/ext4/tests/all/main.rs", ".github/scripts/checked.py")
        self.assertEqual((chosen.level, boots(chosen)), (plan.PULL_REQUEST, {}))
        self.assertEqual(chosen.jobs, {"lint"})
        tested = names(chosen)
        self.assertLessEqual({"ext4", "xtask"}, set(tested["crates"]))
        self.assertIn(".github/scripts/test_checked.py", tested["services"])

    def test_what_the_modules_say_is_checked_for_all_that_nix_reads_of_them(self):
        script = "nixos/test_evaluation.py"
        for path in (
            "nixos/home.nix", "nixos/installed/default.nix", "nixos/evaluation-tests.nix", script,
            "nixos/activation.py", "tests/nixos/unsupported.nix", "tests/nixos/test_activation.py",
            "userspace/init/pam.c", "userspace/init/units/epitaph-next-kernel.service",
        ):
            with self.subTest(path):
                self.assertIn(script, names(choose(path))["services"])
        # A whole run and a night have all.
        for path in ("flake.lock", "flake.nix"):
            self.assertEqual(names(choose(path))["services"], [])
            self.assertEqual(choose(path).level, plan.WHOLE)
            self.assertIn(script, choose(path).scripts)
        self.assertIn(script, plan.choose(TREE, [], None, False).scripts)
        self.assertNotIn(script, names(choose("crates/ext4/src/lib.rs")).get("services", []))

    def test_a_crate_has_all_tested_that_is_built_from_it(self):
        chosen = choose("crates/unit/src/lib.rs")
        self.assertIn("unit", names(chosen)["crates"])
        self.assertIn("init", names(chosen)["services"])
        self.assertNotIn("ext4", names(chosen)["crates"])
        self.assertNotIn("kernel", names(choose("crates/kernel/src/main.rs"))["crates"])

    def test_the_kernel_boots_the_short_suites_and_a_little_emulated(self):
        found = boots(choose("crates/kernel/src/sched/mod.rs"))
        native, emulated = found["x86_64"], found["aarch64"]
        self.assertIn(" user ", options_of(native))
        self.assertIn("--on-one-cpu user", options_of(native))
        self.assertNotIn(" user ", options_of(emulated))
        self.assertIn("--cpus 4", options_of(emulated))
        self.assertNotIn("--on-linux", options_of(native))
        for arch in found.values():
            self.assertIn("--no-benches", options_of(arch))
            # The kernel with its own tests is another one.
            self.assertEqual(len(arch["ktest"]), 1)
            self.assertIn(" ktest ", arch["ktest"][0]["options"])
            self.assertLessEqual(arch["ktest"][0]["seconds"], 180)
            self.assertNotIn(" ktest", options_of(arch))

    def test_the_code_of_one_architecture_boots_only_that(self):
        kernel = "crates/kernel/src"
        for arch, paths in {
            "aarch64": ("arch/aarch64/its.rs", "asm/aarch64_switch.S", "asm/vdso_aarch64.S"),
            "x86_64": ("arch/x86_64/apic.rs", "asm/x86_64_switch.asm", "asm/vdso_x86_64.S"),
        }.items():
            for path in paths:
                with self.subTest(path):
                    found = boots(choose(f"{kernel}/{path}"))
                    self.assertEqual(list(found), [arch])
                    self.assertIn(" user ", options_of(found[arch]))
                    self.assertIn(" ktest ", found[arch]["ktest"][0]["options"])
        both = boots(choose(f"{kernel}/arch/aarch64/its.rs", f"{kernel}/arch/mod.rs"))
        self.assertEqual(sorted(both), ["aarch64", "x86_64"])

    def test_the_tests_of_the_kernel_boot_the_kernel_that_has_them(self):
        found = boots(choose("crates/kernel/src/test/sched.rs"))
        self.assertEqual(sorted(found), ["aarch64", "x86_64"])
        for name in TREE.on_ktest("x86_64"):
            self.assertIn(f" {name} ", found["x86_64"]["ktest"][0]["options"])
        for arch in found.values():
            self.assertIn(" ktest ", arch["ktest"][0]["options"])
            self.assertEqual(arch["boots"], [])
            self.assertEqual(arch["builds"], [])
            self.assertEqual([it["key"] for it in arch["ktest_builds"]], ["-ktest"])

    def test_the_kernel_with_its_own_tests_is_compiled_by_a_job_of_its_own(self):
        found = boots(choose("crates/kernel/src/sched/mod.rs"))
        for arch in found.values():
            [ktest], [others, *_] = arch["ktest_builds"], arch["builds"]
            self.assertEqual((ktest["key"], others["key"]), ("-ktest", ""))
            self.assertEqual(ktest["options"], arch["ktest"][0]["options"])
            self.assertEqual(others["options"].removesuffix(" --share rest"), options_of(arch))

    def test_the_kernel_that_takes_over_is_compiled_by_a_job_of_its_own(self):
        found = boots(choose("crates/kernel/src/sched/mod.rs"))
        self.assertIn(" kexec ", options_of(found["x86_64"]))
        first, second = found["x86_64"]["builds"]
        self.assertEqual((first["key"], second["key"]), ("", "-kexec"))
        self.assertEqual(first["options"], f"{options_of(found['x86_64'])} --share rest")
        self.assertEqual(second["options"], f"{options_of(found['x86_64'])} --share second-kernel")
        # Where nothing boots a second kernel, nothing compiles one.
        self.assertNotIn("kexec", options_of(found["aarch64"]))
        self.assertEqual([it["key"] for it in found["aarch64"]["builds"]], [""])

    def test_a_test_that_has_to_be_named_is_in_no_other_plan(self):
        test = "kexec::databases"
        self.assertIn(test, TREE.areas["named"])
        for path, has in {
            "crates/kernel/src/sched/mod.rs": False,
            "userspace/tests/disk/src/timers.rs": False,
            "crates/kernel/src/uring/mod.rs": True,
            "crates/kernel/src/process/rest.rs": True,
            "crates/handover/src/lib.rs": True,
        }.items():
            with self.subTest(path):
                options = options_of(boots(choose(path))["x86_64"])
                self.assertIn(" kexec ", options)
                self.assertEqual(f" {test}" in options.replace(f"--skip {test}", ""), has)
                self.assertEqual(f"--skip {test}" in options, not has)
        # A pull request without the suite has nothing to leave out.
        self.assertNotIn(test, options_of(boots(choose("crates/kernel/src/uring/mod.rs"))["aarch64"]))
        self.assertNotIn(test, options_of(boots(plan.choose(TREE, [], None, False))["x86_64"]))

    def test_a_changed_test_runs_wherever_it_can(self):
        found = boots(choose("userspace/tests/cases/src/bin/rseq.rs"))
        native = found["x86_64"]["boots"]
        self.assertEqual(len(native), 1)
        for option in ("--kernel both user::rseq", "--on-linux user::rseq", "--on-one-cpu user::rseq"):
            self.assertIn(option, native[0]["options"])
        self.assertIn("--on-one-cpu user::rseq", options_of(found["aarch64"]))
        self.assertEqual(found["aarch64"]["ktest"], [])

    def test_the_files_of_every_suite_boot_something(self):
        first = {}
        for path in plan.git("ls-files", "-z", "tests", "userspace/tests", root=TREE.root).split("\0"):
            suite = "/".join(path.split("/")[:-1][:3])
            if suite not in first and TREE.tests_of(path):
                first[suite] = path
        self.assertIn("userspace/tests/server", first)
        for path in first.values():
            with self.subTest(path):
                self.assertNotEqual(boots(choose(path)), {})

    def test_a_suite_that_changes_is_not_emulated(self):
        for path in ("userspace/tests/server/docker.sh", "userspace/tests/store/lib/bridge.sh"):
            with self.subTest(path):
                self.assertEqual(list(boots(choose(path))), ["x86_64"])

    def test_a_bench_runs_if_it_changes(self):
        found = boots(choose("userspace/tests/cases/src/bin/poll_bench.rs"))
        self.assertEqual(list(found), ["x86_64"])
        options = options_of(found["x86_64"])
        self.assertIn(" user::poll_bench ", options)
        self.assertIn("--no-benches", options)

    def test_a_bench_does_not_run_for_what_it_shares_with_tests(self):
        tests = TREE.tests_of("userspace/tests/cases/src/served.rs")
        self.assertIn("user::fuse_files", tests)
        self.assertNotIn("user::fuse_bench", tests)

    def test_a_console_script_for_the_kernel_with_tests_is_beside_it(self):
        found = boots(choose("tests/console/no_serial.expect"))
        self.assertEqual(list(found), ["aarch64"])
        self.assertEqual(found["aarch64"]["boots"], [])
        self.assertEqual([it["key"] for it in found["aarch64"]["ktest_builds"]], ["-ktest"])
        self.assertIn("console::no_serial", found["aarch64"]["ktest"][0]["options"])

    def test_what_the_login_machine_is_made_of_boots_it(self):
        for path in (
            "nixos/run.nix",
            "tests/console/journal_memory.expect",
            "tests/console/nixos-login.nix",
        ):
            with self.subTest(path):
                found = boots(choose(path))
                self.assertEqual(list(found), ["x86_64"])
                self.assertIn("--kernel epitaph nixos-login --cpus 4", options_of(found["x86_64"]))

    def test_a_pull_request_has_a_few_jobs_that_boot(self):
        every = [f"crates/{path.name}/src/lib.rs" for path in (TREE.root / "crates").iterdir()]
        found = boots(choose(*every, "nixos/default.nix", "userspace/init/src/main.rs"))
        jobs = [it for arch in found.values() for it in arch["boots"]]
        self.assertEqual(len(jobs), plan.MOST[plan.PULL_REQUEST])
        self.assertEqual(len({(it["name"], it["key"]) for it in jobs}), len(jobs))

    def test_a_whole_run_has_everything(self):
        chosen = plan.choose(TREE, [], None, False)
        found = boots(chosen)
        self.assertEqual(set(found), {"x86_64", "aarch64"})
        self.assertEqual(chosen.jobs, {"lint", "rust", "translated-commands"})
        native, emulated = (options_of(found[arch]) for arch in ("x86_64", "aarch64"))
        self.assertNotIn("--no-benches", native)
        self.assertIn("--no-benches", emulated)
        for arch in found.values():
            self.assertEqual([it["units"] for it in arch["boots"]].count(True), 1)
        for options in (native, emulated):
            self.assertNotIn("--on-one-cpu", options)
            self.assertNotIn("--cpus", options)


class Graph(unittest.TestCase):
    LOCK = """
[[package]]
name = "ours"
dependencies = ["theirs"]
[[package]]
name = "other"
dependencies = []
[[package]]
name = "theirs"
version = "1.0"
source = "registry"
dependencies = ["deep"]
[[package]]
name = "deep"
version = "%s"
source = "registry"
"""

    def test_a_lockfile_changes_the_crates_that_are_built_otherwise(self):
        self.assertEqual(plan.relocked(self.LOCK % 1, self.LOCK % 2), {"ours"})
        self.assertEqual(plan.relocked(self.LOCK % 1, self.LOCK % 1), set())

    def test_a_new_member_leaves_the_settings_as_they_are(self):
        was = '[workspace]\nmembers = ["a"]\n[workspace.dependencies]\na = {path = "a"}\nx = "1"\n'
        self.assertEqual(plan.settings(was), plan.settings(was.replace('["a"]', '["a", "b"]')))
        self.assertNotEqual(plan.settings(was), plan.settings(was.replace('x = "1"', 'x = "2"')))

    def test_who_reads_a_file_of_another_crate(self):
        readers = TREE.readers()
        self.assertIn("crates/xtask", readers["docs/performance.md"])
        for path, crates in readers.items():
            self.assertNotIn(TREE.crate_of(path), crates)


class Caches(unittest.TestCase):
    ARCHS = {"ubuntu-24.04": "X64", "ubuntu-24.04-arm": "ARM64"}

    def share(self, *changed, was=None):
        """How much of the code is stale after a change."""
        text = lambda path: (was or {}).get(path) or TREE.read(path)
        return caches.stale_share(TREE, LINES, changed, text)

    def made(self, event, *changed, keys=None, was=None):
        """The builds that a run makes if these files changed since the last."""
        if keys is None:
            keys = [
                f"cargo-{name}-{self.ARCHS[table['runner']]}.flake-commit"
                for name, table in KEPT["builds"].items()
            ]
        text = lambda path: (was or {}).get(path) or TREE.read(path)
        found, _ = caches.builds(TREE, keys, event, lambda commit: (list(changed), text))
        return {it["cache"] for it in found}

    def kernels(self, event, changed, keys=None, was=None):
        """The kernels of which a run keeps anew what the compiler knows, if as
        many lines of these files changed since the last."""
        if keys is None:
            keys = [f"kernel-{name}-ARM64.flake-commit" for name in KEPT["kernels"]]
        text = lambda path: (was or {}).get(path) or TREE.read(path)
        found, _ = caches.kernels(TREE, keys, event, lambda commit: (changed, text))
        return {it["kernel"] for it in found}

    def test_the_list_has_what_the_jobs_of_a_pull_request_take(self):
        texts = [TREE.read(f".github/workflows/{name}.yml") for name in ("boots", "check")]
        find = lambda key: set(re.findall(rf"^ +{key}: (.*)$", "".join(texts), re.M))
        parts = {"unit-crates", "unit-services"}
        taken = find("cache") - {"${{ inputs.arch }}", "unit-${{ matrix.part }}"}
        self.assertEqual(set(KEPT["builds"]), taken | set(plan.SCALES) | parts)
        second = {f"{arch}-kexec" for arch in plan.SCALES}
        self.assertEqual(set(KEPT["kernels"]), set(plan.SCALES) | second)
        others = {it for it in find("shell") if it.startswith("ci-")}
        self.assertEqual(set(KEPT["shells"]), others | {"ci"})

    def test_the_kernels_are_made_as_the_jobs_compile_them(self):
        """Cargo has other names for what it compiles where `CI` is set."""
        command = "env -u CI cargo xtask products "
        self.assertIn(command, TREE.read(".github/workflows/boots.yml"))
        for kind in ("builds", "kernels"):
            for arch in plan.SCALES:
                with self.subTest(kind=kind, arch=arch):
                    self.assertTrue(KEPT[kind][arch]["build"].startswith(command))
        for arch in plan.SCALES:
            with self.subTest(arch=arch):
                second = KEPT["kernels"][f"{arch}-kexec"]["build"]
                self.assertTrue(second.startswith(command))
                self.assertIn(f" --share second-kernel --arch {arch} ", second)

    def test_a_job_looks_where_main_keeps_what_is_known_of_a_kernel(self):
        """GitHub's cache has the paths as a part of the key."""
        find = lambda action: re.findall(
            r"^ +path: (.*/quick/incremental)$",
            TREE.read(f".github/actions/{action}/action.yml"),
            re.M,
        )
        self.assertEqual(len(find("setup")), 1)
        self.assertEqual(find("setup"), find("save"))

    def test_a_merge_replaces_the_kernels_once_half_of_the_code_is_stale(self):
        self.assertEqual(self.made("push", "crates/abi/src/lib.rs"), {"x86_64", "aarch64"})
        for crate in ("ext4", "net", "unit", "xtask"):
            with self.subTest(crate):
                self.assertEqual(self.made("push", f"crates/{crate}/src/lib.rs"), set())

    def test_the_night_replaces_all_that_is_behind(self):
        every = set(KEPT["builds"])
        for path in ("crates/ext4/src/lib.rs", "crates/ext4/tests/all/main.rs"):
            with self.subTest(path):
                self.assertEqual(self.made("schedule", path), every)
        nothing = ["crates/kernel/src/main.rs", "docs/boot.md", "nixos/run.nix"]
        self.assertEqual(self.made("schedule", *nothing), set())
        self.assertEqual(self.made("workflow_dispatch"), every)

    def test_what_helps_nobody_is_always_replaced(self):
        every = set(KEPT["builds"])
        manifest = TREE.read("Cargo.toml")
        options = {"Cargo.toml": manifest.replace("opt-level = 2", "opt-level = 1")}
        self.assertEqual(self.made("push", keys=["cargo-lint-X64.flake-commit"]), every - {"lint"})
        self.assertEqual(self.made("push", "flake.lock"), every)
        self.assertEqual(self.made("push", "Cargo.toml", was=options), every)
        command = {caches.CACHES: TREE.read(caches.CACHES).replace("--part crates", "--part all")}
        self.assertEqual(self.made("push", caches.CACHES, was=command), {"unit-crates"})

    def test_a_merge_replaces_what_is_known_of_the_kernels_once_many_lines_changed(self):
        every, few = set(KEPT["kernels"]), KEPT["kernels"]["x86_64"]["lines"] - 1
        kernel, vfs = "crates/kernel/src/trap.rs", "crates/vfs/src/lib.rs"
        for changed, made in [
            ({kernel: few}, set()),
            ({kernel: few + 1}, every),
            ({kernel: few, vfs: 1}, every),
            ({"crates/unit/src/lib.rs": 9999}, set()),
            ({"crates/vfs/tests/all/main.rs": 9999, "docs/boot.md": 9999}, set()),
        ]:
            with self.subTest(changed):
                self.assertEqual(self.kernels("push", changed), made)
        self.assertEqual(self.kernels("schedule", {kernel: 1}), every)
        self.assertEqual(self.kernels("schedule", {"docs/boot.md": 1}), set())
        self.assertEqual(self.kernels("workflow_dispatch", {}), every)

    def test_what_another_compiler_knew_is_always_replaced(self):
        every = set(KEPT["kernels"])
        kept = ["kernel-x86_64-ARM64.flake-commit"]
        self.assertEqual(self.kernels("push", {}, kept), every - {"x86_64"})
        self.assertEqual(self.kernels("push", {"flake.lock": 1}), every)
        options = {"Cargo.toml": TREE.read("Cargo.toml").replace("opt-level = 2", "opt-level = 1")}
        self.assertEqual(self.kernels("push", {"Cargo.toml": 1}, was=options), every)

    def test_what_is_known_of_a_kernel_that_is_another_to_cargo_is_replaced(self):
        every = set(KEPT["kernels"])
        kernel, vfs, xtask = (f"crates/{it}/Cargo.toml" for it in ("kernel", "vfs", "xtask"))

        def put(path, before, text):
            """A file as it was, with something more in it."""
            old = TREE.read(path)
            self.assertIn(before, old)
            return {path: old.replace(before, text + before, 1)}

        def locked(name):
            """The lockfile with another version of a package."""
            start = f'name = "{name}"\nversion = "'
            old = TREE.read("Cargo.lock")
            self.assertIn(start, old)
            return {"Cargo.lock": old.replace(start, f"{start}9")}

        for what, was, made in [
            ("a feature", put(vfs, "[package]", "[features]\nmore = []\n"), every),
            ("a dependency", put(kernel, "abi.workspace", 'more = "1"\n'), every),
            ("a version", put(vfs, '0.0.0"\n', "9."), every),
            ("a crate of the registry", locked("hashbrown"), every),
            ("what all ask of a crate", put("Cargo.toml", 'path = "crates/vfs"', "a = 1, "), every),
            ("another crate", put(xtask, "[package]", "[features]\nmore = []\n"), set()),
            ("a comment", put(vfs, "[package]", "# More\n"), set()),
            ("the version of the project", locked("xtask"), set()),
        ]:
            with self.subTest(what):
                self.assertEqual(self.kernels("push", dict.fromkeys(was, 1), was=was), made)

    def test_a_crate_is_stale_with_all_that_is_built_from_it(self):
        self.assertIsNone(self.share("crates/kernel/src/main.rs"))
        # A test is built from its crate, and nothing from a test.
        self.assertEqual(self.share("crates/vfs/tests/all/main.rs"), 0)
        vfs, xtask, both = (
            self.share(*(f"crates/{name}/src/lib.rs" for name in names))
            for names in (["vfs"], ["xtask"], ["vfs", "xtask"])
        )
        self.assertGreater(vfs * sum(LINES.values()), LINES["crates/vfs"])
        self.assertAlmostEqual(both, vfs + xtask)

    def test_a_new_version_is_no_reason(self):
        manifest = TREE.read("Cargo.toml")
        was = {"Cargo.toml": manifest.replace(plan.version(manifest), "0.0.1")}
        self.assertIsNone(self.share("Cargo.toml", was=was))

    def test_a_shell_is_made_if_there_is_none_for_its_files(self):
        digests = {"shells": "s", "packages": "p"}
        made = lambda keys, event="push": [
            f"{it['shell']} {it['runner']}" for it in caches.shells(TREE, keys, event, digests)
        ]
        kept = ["packages-X64.p", "packages-ARM64.p"] + [
            f"shell-{name}-{self.ARCHS[runner]}.s"
            for name, runners in KEPT["shells"].items()
            for runner in runners
        ]
        self.assertEqual(made(kept), [])
        self.assertEqual(made(kept[1:]), ["ci-boot ubuntu-24.04"])
        self.assertEqual(made([it for it in kept if it != "shell-ci-ARM64.s"]), ["ci ubuntu-24.04-arm"])
        self.assertEqual(len(made(kept, "workflow_dispatch")), len(kept) - 2)


class Passed(unittest.TestCase):
    def needs(self, planned, **results):
        needs = {name: {"result": result, "outputs": {}} for name, result in results.items()}
        outputs = {"jobs": json.dumps(planned)}
        return {"plan": {"result": "success", "outputs": outputs}} | needs

    def test_only_a_job_that_nobody_planned_may_be_skipped(self):
        for planned, result, is_passed in [
            (True, "success", True),
            (True, "skipped", False),
            (True, "failure", False),
            (True, "cancelled", False),
            (False, "skipped", True),
            (False, "failure", False),
            (False, "cancelled", False),
        ]:
            with self.subTest(planned=planned, result=result):
                needs = self.needs(["lint"] * planned, lint=result, unit="skipped")
                self.assertEqual(plan.passed(needs), [] if is_passed else ["lint"])

    def test_without_a_plan_nothing_passed(self):
        for result in ("failure", "cancelled", "skipped"):
            needs = {"plan": {"result": result, "outputs": {}}, "lint": {"result": "skipped"}}
            self.assertEqual(plan.passed(needs), ["plan"])


if __name__ == "__main__":
    unittest.main()
