//! `cargo xtask lint`: every check of the sources that runs none of them, as
//! CI makes them.

use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;
use std::sync::Mutex;

use crate::platform::Target;
use crate::utils::{run_command, side_by_side, workspace_root};

/// The feature sets the kernel is built with.
const KERNELS: [&str; 7] = [
    "",
    "ktest",
    "profile",
    "ktest,profile",
    "kcov",
    "check-heap",
    "handover",
];

/// Shell programs of the repository itself. Those of the images run in a
/// busybox shell.
const SCRIPTS: [&str; 6] = [
    ".github/actions/save/store",
    ".github/actions/setup/sources",
    ".github/scripts/cache.sh",
    ".github/scripts/version-check.sh",
    "apps/run/run.sh",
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
    lints.look("the lists of tests", || {
        unlisted_tests(&root.join("crates"))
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

/// Files of tests that are a program of their own beside `all`: the boots of
/// NixOS systems build this one without the others.
const APART: [&str; 1] = ["unit/tests/nixos.rs"];

/// What is wrong with the tests of the crates in `crates` whose files are
/// modules of one program, `tests/all`. A file that its `main.rs` does not
/// name would never run, and one beside it would be a program more.
fn unlisted_tests(crates: &Path) -> Result<Vec<String>, String> {
    let mut wrong = Vec::new();
    for name in names(crates)? {
        let tests = crates.join(&name).join("tests");
        let main = tests.join("all/main.rs");
        if !main.is_file() {
            continue;
        }
        let listed = fs::read_to_string(&main).map_err(|err| failed(&main, err))?;
        for file in names(&tests)?.iter().filter(|file| file.ends_with(".rs")) {
            let path = format!("{name}/tests/{file}");
            if !APART.contains(&path.as_str()) {
                wrong.push(format!("{path} belongs into {name}/tests/all"));
            }
        }
        for file in names(&tests.join("all"))? {
            let module = file.strip_suffix(".rs").filter(|&module| module != "main");
            let line = module.map(|module| format!("mod {module};"));
            if let Some(line) = line.filter(|line| !listed.lines().any(|it| it == line)) {
                wrong.push(format!("{name}/tests/all/main.rs lacks `{line}`"));
            }
        }
    }
    Ok(wrong)
}

/// The names of what is in the directory `dir`, in order.
fn names(dir: &Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| failed(dir, err))? {
        let name = entry.map_err(|err| failed(dir, err))?.file_name();
        names.push(name.to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

fn failed(path: &Path, err: io::Error) -> String {
    format!("{}: {err}", path.display())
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
        let crates = std::env::temp_dir().join(format!("epitaph-lint-{}", std::process::id()));
        let write = |file: &str, text: &str| {
            let path = crates.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write("unit/tests/all/main.rs", "mod common;\nmod bus;\n");
        write("unit/tests/all/common/mod.rs", "");
        write("unit/tests/all/bus.rs", "");
        write("unit/tests/nixos.rs", "");
        // Each file of this one is a program.
        write("vfs/tests/names.rs", "");
        write("abi/src/lib.rs", "");
        let before = unlisted_tests(&crates);
        write("unit/tests/zones.rs", "");
        write("unit/tests/all/bus_random.rs", "");
        write("vfs/tests/all/main.rs", "");
        let after = unlisted_tests(&crates);
        fs::remove_dir_all(&crates).unwrap();
        assert_eq!(before.unwrap(), [""; 0]);
        let found = [
            "unit/tests/zones.rs belongs into unit/tests/all",
            "unit/tests/all/main.rs lacks `mod bus_random;`",
            "vfs/tests/names.rs belongs into vfs/tests/all",
        ];
        assert_eq!(after.unwrap(), found);
    }
}
