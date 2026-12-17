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
        // Run both bash checks before clearing the snapshot so the first reuses
        // true's loader and libc and the second reuses bash's own units.
        assert!(counts(BASH, &["--norc", "-c", "true"]).1 > 100);
        counts(
            BASH,
            &[
                "--norc",
                "-ec",
                "(/nix/profile/bin/true); exec /nix/profile/bin/true",
            ],
        );
        fs::remove_dir_all(DIR).unwrap();
    });
}
