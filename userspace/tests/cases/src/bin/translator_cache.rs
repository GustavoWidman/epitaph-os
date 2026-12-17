//! Reuse translations across exec, including the interpreter and libc.
use cases::translator::{cache_counts, installed_once, make_cache_dir, CACHE, LOG};
use std::{fs, io::Write, process::Command};
epitaph::native!();

const DIR: &str = "/tmp/translations";
const TRUE: &str = "/nix/profile/bin/true";
const BASH: &str = "/nix/profile/bin/bash";

fn counts(path: &str, args: &[&str]) -> (usize, usize, usize) {
    cache_counts(DIR, path, args)
}

fn main() {
    installed_once(|| {
        make_cache_dir(DIR, 0o700);
        let cold = counts(TRUE, &[]);
        let warm = counts(TRUE, &[]);

        writeln!(
            fs::File::create("/dev/console").unwrap(),
            "true (generated, restored, relocated) cold {cold:?} warm {warm:?}"
        )
        .unwrap();
        assert!(
            cold.0 > 100 && cold.1 == 0 && warm.1 > cold.0 * 9 / 10 && warm.0 < cold.0 / 10,
            "{cold:?} {warm:?}"
        );
        let file = fs::read_dir(DIR).unwrap().next().unwrap().unwrap().path();
        let valid = fs::read(&file).unwrap();
        let off = Command::new(TRUE)
            .env_remove(CACHE)
            .env(LOG, "1")
            .output()
            .unwrap();
        assert!(off.status.success() && off.stderr.is_empty());
        assert_eq!(fs::read(&file).unwrap(), valid);
        // Run a single bash process against true's snapshot so we verify both
        // cross-program reuse (loader and libc) and fork/exec chains in one start.
        let bash = Command::new(BASH)
            .args([
                "--norc",
                "-ec",
                "(/nix/profile/bin/true); exec /nix/profile/bin/true",
            ])
            .env(CACHE, DIR)
            .env(LOG, "1")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&bash.stderr);
        assert!(bash.status.success(), "{BASH} {} {log}", bash.status);
        let parse = |line: &str, name: &str| {
            line.rsplit_once(name)
                .unwrap_or_else(|| panic!("{BASH} {line:?}"))
                .1
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap()
        };
        let lines: Vec<_> = log
            .lines()
            .filter(|line| line.starts_with("translator: generated="))
            .collect();
        assert!(
            lines.len() >= 3,
            "{BASH}: expected >= 3 flushes, got {log:?}"
        );
        let mut shared = false;
        for line in &lines {
            assert!(line.contains("dirty=false"), "{BASH}: {line:?}");
            if parse(line, "generated=") > 100 && parse(line, "restored=") > 100 {
                shared = true;
            }
        }
        assert!(shared, "{BASH}: expected cross-program reuse, got {log:?}");
        fs::remove_dir_all(DIR).unwrap();
    });
}
