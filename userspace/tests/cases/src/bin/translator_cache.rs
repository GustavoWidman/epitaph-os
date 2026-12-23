//! Reuse translations across fork and exec, including the interpreter and libc.
use cases::translator::{cache_counts, installed_once, make_cache_dir, snapshots, CACHE, LOG};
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
        let contents = || {
            let mut files = snapshots(DIR);
            files.sort();
            let read = |path: std::path::PathBuf| (fs::read(&path).unwrap(), path);
            files.into_iter().map(read).collect::<Vec<_>>()
        };
        let valid = contents();
        // The program, its loader and libc at least.
        assert!(valid.len() >= 3, "{} files", valid.len());
        let off = Command::new(TRUE)
            .env_remove(CACHE)
            .env(LOG, "1")
            .output()
            .unwrap();
        assert!(off.status.success() && off.stderr.is_empty());
        assert!(
            contents() == valid,
            "a run without the variable wrote files"
        );
        // Another program finds what the two have in common the first time.
        let other = counts(BASH, &["--norc", "-c", ":"]);
        assert!(other.0 > 100 && other.1 > cold.0 / 3, "{other:?}");
        let files = snapshots(DIR).len();
        assert!(files > valid.len(), "{files} files");
        // A program that a new one starts finds its own translations, also
        // when it takes the place of the new one.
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
        let mut found = 0;
        for line in &lines {
            assert!(line.contains("dirty=false"), "{BASH}: {line:?}");
            let (generated, restored) = (parse(line, "generated="), parse(line, "restored="));
            found += usize::from(restored > cold.0 * 9 / 10 && generated < cold.0 / 10);
        }
        assert_eq!(
            found, 2,
            "{BASH}: expected both of true to reuse, got {log:?}"
        );
        assert_eq!(snapshots(DIR).len(), files);
        fs::remove_dir_all(DIR).unwrap();
    });
}
