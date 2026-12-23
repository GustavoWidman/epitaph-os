//! `cargo xtask lint`: every check of the sources that runs none of them, as
//! CI makes them.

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
const SCRIPTS: [&str; 4] = [
    ".github/actions/save/store",
    ".github/actions/setup/sources",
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
    use super::workspace_root;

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
}
