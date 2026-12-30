"""Check how the results of runs become the table of seconds."""

import json
import pathlib
import tempfile
import unittest
import unittest.mock

import seconds


def result(name, took, arch="x86_64", cpus=4, kernel="epitaph", outcome="pass"):
    return {
        "name": name,
        "kernel": kernel,
        "arch": arch,
        "cpus": cpus,
        "outcome": outcome,
        "duration_ms": None if took is None else round(took * 1000),
    }


class Table(unittest.TestCase):
    def test_a_long_test_has_a_row_and_the_short_ones_share_that_of_the_boot(self):
        rows = seconds.table(
            [[
                result("boot::user", 80),
                result("user::long", 5),
                result("user::long", 7),
                result("user::long", 90),
                result("user::long", 0.1, arch="aarch64", cpus=1),
                result("user::a", 0.6),
                result("user::b", 0.8),
                result("user::b", 1, kernel="linux"),
                result("user::failed", 60, outcome="fail"),
                result("user::skipped", None, outcome="skip"),
            ]]
        )
        self.assertEqual(
            rows,
            {
                "user::long": [7, None, None, 0, None, None],
                # 1.4 for the short ones, and for all else 80 less 8.4 and less the
                # 60 of the one that failed.
                "boot::user": [13, None, None, None, 1, None],
            },
        )

    def test_the_tests_of_the_kernel_are_always_together(self):
        rows = seconds.table(
            [[result("boot::ktest", 44), result("ktest::mm::a", 30), result("ktest::mm::b", 12)]]
        )
        self.assertEqual(rows, {"boot::ktest": [44] + [None] * 5})

    def test_a_test_with_a_boot_of_its_own_is_no_part_of_the_others(self):
        rows = seconds.table(
            [[result("boot::user", 5), result("user::a", 1), result("boot::nfs_away", 49),
              result("user::nfs_away", 48)]]
        )
        self.assertEqual({name: row[0] for name, row in rows.items()},
                         {"boot::user": 5, "user::nfs_away": 49})

    def test_a_short_test_has_the_seconds_of_a_long_boot_of_its_own(self):
        rows = seconds.table(
            [[result("boot::services", 5), result("boot::nfs_down", 12),
              result("services::nfs_down", 0.5)]]
        )
        self.assertEqual({name: row[0] for name, row in rows.items()},
                         {"boot::services": 5, "services::nfs_down": 12})

    def test_a_test_of_the_name_of_a_suite_has_no_boot_of_its_own(self):
        rows = seconds.table(
            [[result("boot::services", 9), result("services::swap", 4), result("boot::swap", 7),
              result("swap::a", 3)]]
        )
        self.assertEqual({name: row[0] for name, row in rows.items()},
                         {"boot::services": 5, "services::swap": 4, "boot::swap": 4, "swap::a": 3})

    def test_a_script_of_the_name_of_its_boot_leaves_it_its_row(self):
        rows = seconds.table(
            [[result("boot::nixos-login", 9), result("console::nixos-login", 1)]]
        )
        self.assertEqual({name: row[0] for name, row in rows.items()}, {"boot::nixos-login": 9})

    def test_a_boot_without_tests_of_its_name_has_its_own_time(self):
        rows = seconds.table([[result("boot::nixos-installed-hang", 200), result("kexec::pids", 9)]])
        self.assertEqual({name: row[0] for name, row in rows.items()},
                         {"boot::nixos-installed-hang": 200, "kexec::pids": 9})

    def test_what_the_runs_did_not_have_stays(self):
        old = {
            "user::gone": [9] + [None] * 5,
            "user::other": [None, None, 8] + [None] * 3,
            "swap::touch": [3] + [None] * 5,
            "boot::swap": [4] + [None] * 5,
        }
        found = [result("boot::user", 9), result("user::new", 6)]
        names = {(it["name"], seconds.column(it)) for it in found}
        rows = seconds.merged(old, seconds.table([found]), names)
        self.assertEqual({name: row[:3] for name, row in rows.items()}, {
            "boot::swap": [4, None, None],
            "boot::user": [3, None, None],
            "swap::touch": [3, None, None],
            "user::new": [6, None, None],
            "user::other": [None, None, 8],
        })

    def test_what_failed_keeps_its_number(self):
        old = {
            "boot::services": [None, None, 90] + [None] * 3,
            "services::timer": [None, None, 7] + [None] * 3,
            "services::gone": [None, None, 5] + [None] * 3,
            "user::hangs": [4] + [None] * 5,
        }
        found = [
            result("boot::services", 240, arch="aarch64", outcome="fail"),
            result("services::swap", 80, arch="aarch64"),
            result("services::timer", None, arch="aarch64", outcome="fail"),
            result("boot::user", 65),
            result("user::hangs", 60, outcome="fail"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory, "results.json")
            path.write_text(json.dumps(found))
            table = pathlib.Path(directory, "seconds.txt")
            table.write_text(seconds.write(old))
            with unittest.mock.patch.object(seconds, "TABLE", table):
                seconds.main([str(path)])
            rows = seconds.read(table.read_text())
        self.assertEqual({name: row[:3] for name, row in rows.items()}, {
            "boot::services": [None, None, 90],
            "boot::user": [5, None, None],
            "services::swap": [None, None, 80],
            "services::timer": [None, None, 7],
            "user::hangs": [4, None, None],
        })

    def test_a_table_that_is_far_off_shows(self):
        old = {"user::a": [10, 8] + [None] * 4, "user::gone": [6] + [None] * 5, "user::b": [90] + [None] * 5}
        new = {"user::a": [14, 13] + [None] * 4, "user::new": [30] + [None] * 5, "user::b": [99] + [None] * 5}
        lines = seconds.compared(old, new).splitlines()
        self.assertEqual(lines[2:4], ["| x86_64 | 106 | 143 |", "| x86_64-1cpu | 8 | 13 |"])
        self.assertEqual(lines[5], "3 tests are far off, among them:")
        self.assertEqual(lines[9:], [
            "| user::new | x86_64 | 0 | 30 |",
            "| user::gone | x86_64 | 6 | 0 |",
            "| user::a | x86_64-1cpu | 8 | 13 |",
        ])
        self.assertEqual(len(seconds.compared(old, old).splitlines()), 4)

    def test_only_the_largest_differences_show(self):
        new = {f"user::{took}": [took] + [None] * 5 for took in range(10, 50)}
        lines = seconds.compared({}, new).splitlines()
        self.assertEqual(lines[4], "40 tests are far off, among them:")
        self.assertEqual((lines[8], lines[-1]),
                         ("| user::49 | x86_64 | 0 | 49 |", "| user::30 | x86_64 | 0 | 30 |"))

    def test_a_table_is_read_as_it_was_written(self):
        rows = {"boot::user": [1, 2, 3, 4, 5, None], "user::a": [None, None, 7, None, None, 8]}
        self.assertEqual(seconds.read(seconds.write(rows)), rows)
        table = seconds.read(seconds.TABLE.read_text())
        self.assertEqual(seconds.write(table), seconds.TABLE.read_text())

    def test_a_directory_has_the_results_of_many_jobs(self):
        with tempfile.TemporaryDirectory() as directory:
            for job in ("one", "two"):
                path = pathlib.Path(directory, job, "build")
                path.mkdir(parents=True)
                (path / "test-results.json").write_text(json.dumps([result(f"user::{job}", 3)]))
            found = seconds.results([directory])
            self.assertEqual([it[0]["name"] for it in found], ["user::one", "user::two"])


if __name__ == "__main__":
    unittest.main()
