//! `cargo xtask lint`: every check of the sources that runs none of them, as
//! CI makes them.

use std::path::Path;
use std::process::Command;

use crate::platform::Target;
use crate::utils::{run_command, workspace_root};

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
/// something.
pub(crate) fn lint() -> Result<(), String> {
    let root = workspace_root();
    let userspace = root.join("userspace");
    let (tests, init) = (userspace.join("tests"), userspace.join("init"));
    let translator = userspace.join("translator");
    let mut lints = Lints::default();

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
    for target in [Target::X86_64, Target::Aarch64] {
        let arch = target.as_str();
        for features in KERNELS {
            let name = match features {
                "" => format!("the {arch} kernel"),
                _ => format!("the {arch} kernel with {features}"),
            };
            let target = format!("--target={}", target.kernel_target());
            let features = format!("--features={features}");
            lints.clippy(&name, &root, &["-p=kernel", &target, &features, "--locked"]);
        }
        let loader = format!("--target={}", target.loader_target());
        lints.clippy(
            &format!("the {arch} loader"),
            &root,
            &["-p=loader", &loader, "--locked"],
        );
        let linux = format!("--target={}", target.linux_target());
        lints.clippy(
            &format!("the {arch} translator"),
            &translator,
            &["--release", "--bins", "--examples", &linux, "--locked"],
        );
        lints.clippy(
            &format!("the {arch} userspace tests"),
            &tests,
            &["--workspace", "--release", &linux, "--locked"],
        );
        lints.clippy(
            &format!("the {arch} service manager"),
            &init,
            &["--release", &linux],
        );
    }
    lints.run("the workflows".to_string(), &root, "actionlint", &[]);
    lints.run("the scripts".to_string(), &root, "shellcheck", &SCRIPTS);
    lints.finish()
}

#[derive(Default)]
struct Lints {
    failed: Vec<String>,
}

impl Lints {
    fn clippy(&mut self, what: &str, dir: &Path, options: &[&str]) {
        let args = [&["clippy", "--quiet"], options, &["--", "-Dwarnings"]].concat();
        self.run(what.to_string(), dir, "cargo", &args);
    }

    fn run(&mut self, name: String, dir: &Path, program: &str, args: &[&str]) {
        println!("checking {name}");
        let mut command = Command::new(program);
        if let Err(err) = run_command(command.current_dir(dir).args(args), &name) {
            println!("{err}");
            self.failed.push(name);
        }
    }

    fn finish(self) -> Result<(), String> {
        match self.failed.as_slice() {
            [] => Ok(()),
            failed => Err(format!("{} found something", failed.join(", "))),
        }
    }
}
