//! `cargo xtask lint`: every check of the sources that runs none of them, as
//! CI makes them.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use crate::platform::Target;
use crate::utils::{run_command, side_by_side, workspace_root};

/// The feature sets the kernel is built with.
const KERNELS: [&str; 6] = [
    "",
    "ktest",
    "profile",
    "ktest,profile",
    "kcov",
    "check-heap",
];

/// Shell programs of the repository itself. Those of the images run in a
/// busybox shell.
const SCRIPTS: [&str; 5] = [
    ".github/actions/save/store",
    ".github/actions/setup/sources",
    ".github/scripts/cache.sh",
    ".github/scripts/version-check.sh",
    "crates/ext4/tests/data/mke2fs.sh",
];

/// Makes every check, and fails with the names of those that found
/// something. Cargo lets one command at a time into a target directory, so
/// each lane has its own.
pub(crate) fn lint() -> Result<(), String> {
    let root = workspace_root();
    let userspace = root.join("userspace");
    let (tests, init) = (userspace.join("tests"), userspace.join("init"));
    let translator = userspace.join("translator");
    let lints = Lints::default();

    for (what, dir) in [
        ("the workspace", &root),
        ("the userspace tests", &tests),
        ("the Rust target tests", &tests.join("rust")),
        ("the service manager", &init),
        ("the translator", &translator),
    ] {
        lints.run(
            format!("format of {what}"),
            dir,
            "cargo",
            &["fmt", "--all", "--check"],
        );
    }
    lints.run("the workflows".to_string(), &root, "actionlint", &[]);
    lints.run(
        "the workflow to measure with".to_string(),
        &root,
        "actionlint",
        &[".github/measure.yml"],
    );
    lints.run("the scripts".to_string(), &root, "shellcheck", &SCRIPTS);
    lints.look("the list of the tests of `unit`", || {
        unlisted_tests(&root.join("crates/unit/tests"))
    });
    let targets = [Target::X86_64, Target::Aarch64];
    side_by_side(vec![
        Box::new(|| {
            lints.clippy(
                "the host crates",
                &root,
                &[
                    "--workspace",
                    "--exclude=kernel",
                    "--exclude=loader",
                    "--all-targets",
                    "--locked",
                ],
            );
            lints.kernels(Target::X86_64, "target");
            Ok(())
        }),
        Box::new(|| {
            lints.kernels(Target::Aarch64, "target/lint");
            Ok(())
        }),
        Box::new(|| {
            for target in targets {
                let linux = format!("--target={}", target.linux_target());
                lints.clippy(
                    &format!("the {} translator", target.as_str()),
                    &translator,
                    &["--release", "--bins", "--examples", &linux, "--locked"],
                );
                lints.clippy(
                    &format!("the {} userspace tests", target.as_str()),
                    &tests,
                    &["--workspace", "--release", &linux, "--locked"],
                );
                lints.clippy(
                    &format!("the {} service manager", target.as_str()),
                    &init,
                    &["--release", &linux],
                );
            }
            Ok(())
        }),
    ])?;
    lints.finish()
}

/// What is wrong with the files of tests in `dir`, which are modules of one
/// program, `all`, as each program compiles the whole manager. One that its
/// `main.rs` does not name would never run. `nixos.rs` alone is a program of
/// its own, which the boots of NixOS systems build without the others.
fn unlisted_tests(dir: &Path) -> Result<Vec<String>, String> {
    let names = |dir: &Path| -> Result<Vec<String>, String> {
        let failed = |err| format!("{}: {err}", dir.display());
        let mut names = Vec::new();
        for entry in fs::read_dir(dir).map_err(failed)? {
            let name = entry.map_err(failed)?.file_name();
            names.extend(name.to_string_lossy().strip_suffix(".rs").map(String::from));
        }
        names.sort();
        Ok(names)
    };
    let all = dir.join("all");
    let main = all.join("main.rs");
    let listed = fs::read_to_string(&main).map_err(|err| format!("{}: {err}", main.display()))?;
    let is_listed = |name: &str| listed.lines().any(|line| line == format!("mod {name};"));
    let beside = names(dir)?.into_iter().filter(|name| name != "nixos");
    let mut wrong: Vec<String> = beside
        .map(|name| format!("{name}.rs belongs into {}", all.display()))
        .collect();
    let within = names(&all)?.into_iter();
    wrong.extend(
        within
            .filter(|name| name != "main" && !is_listed(name))
            .map(|name| format!("{} lacks `mod {name};`", main.display())),
    );
    Ok(wrong)
}

#[derive(Default)]
struct Lints {
    failed: Mutex<Vec<String>>,
}

impl Lints {
    /// Checks the kernel and the loader for `target`, with what cargo makes
    /// in the directory `built` of the workspace.
    fn kernels(&self, target: Target, built: &str) {
        let root = workspace_root();
        let arch = target.as_str();
        let built = format!("--target-dir={built}");
        for features in KERNELS {
            let name = match features {
                "" => format!("the {arch} kernel"),
                _ => format!("the {arch} kernel with {features}"),
            };
            let target = format!("--target={}", target.kernel_target());
            let features = format!("--features={features}");
            let options = ["-p=kernel", &target, &features, &built, "--locked"];
            self.clippy(&name, &root, &options);
        }
        let loader = format!("--target={}", target.loader_target());
        self.clippy(
            &format!("the {arch} loader"),
            &root,
            &["-p=loader", &loader, &built, "--locked"],
        );
    }

    fn clippy(&self, what: &str, dir: &Path, options: &[&str]) {
        let args = [&["clippy", "--quiet"], options, &["--", "-Dwarnings"]].concat();
        self.run(what.to_string(), dir, "cargo", &args);
    }

    /// Makes a check of its own, which returns what it found.
    fn look(&self, name: &str, check: impl FnOnce() -> Result<Vec<String>, String>) {
        let found = check().unwrap_or_else(|err| vec![err]);
        if !found.is_empty() {
            println!("check {name}: {}", found.join("; "));
            self.failed.lock().unwrap().push(name.to_string());
        }
    }

    fn run(&self, name: String, dir: &Path, program: &str, args: &[&str]) {
        let mut command = Command::new(program);
        let action = format!("check {name}");
        if let Err(err) = run_command(command.current_dir(dir).args(args), &action) {
            println!("{err}");
            self.failed.lock().unwrap().push(name);
        }
    }

    fn finish(self) -> Result<(), String> {
        match self.failed.into_inner().unwrap().as_slice() {
            [] => Ok(()),
            failed => Err(format!("{} found something", failed.join(", "))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Assembly that names no section may follow in the same codegen unit.
    #[test]
    fn assembly_ends_in_the_section_it_began_in() {
        let mut files = 0;
        for entry in std::fs::read_dir(workspace_root().join("crates/kernel/src/asm")).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            // The parts of the vDSO, which one `global_asm!` joins.
            if name.starts_with("vdso_") {
                continue;
            }
            files += 1;
            let text = std::fs::read_to_string(&path).unwrap();
            let mut sections = vec![".text"];
            for line in text.lines() {
                let mut words = line.split_whitespace();
                let Some(directive) = words.next() else {
                    continue;
                };
                let mut select = |section| *sections.last_mut().unwrap() = section;
                match directive {
                    ".text" | ".data" | ".bss" => select(directive),
                    ".section" => select(words.next().unwrap()),
                    ".pushsection" => sections.push(words.next().unwrap()),
                    ".popsection" => drop(sections.pop()),
                    _ => {}
                }
            }
            assert_eq!(sections, [".text"], "{name}");
        }
        assert!(files > 0);
    }

    #[test]
    fn a_test_that_would_not_run_is_found() {
        let dir = std::env::temp_dir().join(format!("epitaph-lint-{}", std::process::id()));
        let all = dir.join("all");
        fs::create_dir_all(all.join("common")).unwrap();
        fs::write(all.join("main.rs"), "mod common;\nmod bus;\n").unwrap();
        for file in ["nixos.rs", "all/bus.rs"] {
            fs::write(dir.join(file), "").unwrap();
        }
        assert_eq!(unlisted_tests(&dir).unwrap(), [""; 0]);
        for file in ["zones.rs", "all/bus_random.rs"] {
            fs::write(dir.join(file), "").unwrap();
        }
        let wrong = unlisted_tests(&dir).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(wrong.len(), 2, "{wrong:?}");
        assert!(wrong[0].starts_with("zones.rs belongs into"), "{wrong:?}");
        assert!(wrong[1].ends_with("lacks `mod bus_random;`"), "{wrong:?}");
    }
}
