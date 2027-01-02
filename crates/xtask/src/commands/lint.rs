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
const KERNELS: [&str; 8] = [
    "",
    "ktest",
    "profile",
    "ktest,profile",
    "kcov",
    "check-heap",
    "handover",
    "kvm",
];

/// Shell programs of the repository itself. Those of the images run in a
/// busybox shell.
const SCRIPTS: [&str; 10] = [
    ".github/actions/save/prune",
    ".github/actions/save/unpublished",
    ".github/actions/setup/host",
    ".github/actions/setup/packages",
    ".github/actions/setup/shell",
    ".github/actions/setup/sources",
    ".github/scripts/cache.sh",
    ".github/scripts/version-check.sh",
    "apps/run/run.sh",
    "crates/ext4/tests/data/mke2fs.sh",
];

/// Makes every check, and fails with the names of those that found
/// something. Cargo lets one command at a time into a target directory, so
/// each lane has its own. If it has to be `quick`, it checks the kernel with no
/// feature and with all of them, which between them compile every line that
/// one of [`KERNELS`] has.
pub(crate) fn lint(quick: bool) -> Result<(), String> {
    let root = workspace_root();
    let userspace = root.join("userspace");
    let (tests, init) = (userspace.join("tests"), userspace.join("init"));
    let translator = userspace.join("translator");
    let fuzz = root.join("crates/cairn/fuzz");
    let lints = Lints {
        quick,
        failed: Mutex::default(),
    };

    lints.run("the workflows".to_string(), &root, "actionlint", &[]);
    lints.run(
        "the workflow of a proof".to_string(),
        &root,
        "actionlint",
        &[".github/proof.yml"],
    );
    lints.run("the scripts".to_string(), &root, "shellcheck", &SCRIPTS);
    lints.look("the lists of tests", || {
        unlisted_tests(&root.join("crates"))
    });
    let targets = [Target::X86_64, Target::Aarch64];
    side_by_side(vec![
        Box::new(|| {
            for (what, dir) in [
                ("the workspace", &root),
                ("the userspace tests", &tests),
                ("the Rust target tests", &tests.join("rust")),
                ("the service manager", &init),
                ("the translator", &translator),
                ("the fuzz targets", &fuzz),
            ] {
                lints.run(
                    format!("format of {what}"),
                    dir,
                    "cargo",
                    &["fmt", "--all", "--check"],
                );
            }
            Ok(())
        }),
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
            // With what is there of the crates that both have.
            let built = format!("--target-dir={}", root.join("target").display());
            lints.clippy(
                "the fuzz targets",
                &fuzz,
                &["--no-default-features", "--all-targets", &built, "--locked"],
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

struct Lints {
    quick: bool,
    failed: Mutex<Vec<String>>,
}

impl Lints {
    /// Checks the kernel and the loader for `target`, with what cargo makes
    /// in the directory `built` of the workspace.
    fn kernels(&self, target: Target, built: &str) {
        let root = workspace_root();
        let arch = target.as_str();
        let built = format!("--target-dir={built}");
        let kernel = format!("--target={}", target.kernel_target());
        let check = |with: &str, features: &str| {
            let name = format!("the {arch} kernel{with}");
            let options = ["-p=kernel", &kernel, features, &built, "--locked"];
            self.clippy(&name, &root, &options);
        };
        for features in KERNELS.iter().filter(|it| !self.quick || it.is_empty()) {
            let with = match *features {
                "" => String::new(),
                _ => format!(" with {features}"),
            };
            check(&with, &format!("--features={features}"));
        }
        if self.quick {
            check(" with every feature", "--all-features");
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
        // The loader has the kernel in it, whatever that is.
        command.env("EPITAPH_KERNEL", "/dev/null");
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

    /// The conditions of `text`, each the whole argument of a `cfg`, or the
    /// first one of a `cfg_attr`.
    fn conditions(text: &str) -> Vec<&str> {
        let mut found = Vec::new();
        for begin in ["cfg(", "cfg!(", "cfg_attr("] {
            for (at, _) in text.match_indices(begin) {
                let argument = &text[at + begin.len()..];
                let mut depth = 0;
                let end = argument.find(|c| {
                    match c {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    depth < 0 || depth == 0 && c == ','
                });
                found.push(&argument[..end.expect("it ends")]);
            }
        }
        found
    }

    /// The features that `condition` names, each once.
    fn features(condition: &str) -> Vec<&str> {
        let names = condition.split("feature = \"").skip(1);
        let mut names: Vec<&str> = names.filter_map(|it| it.split('"').next()).collect();
        names.sort();
        names.dedup();
        names
    }

    fn sources(dir: &Path, found: &mut Vec<(String, String)>) {
        for name in names(dir).unwrap() {
            let path = dir.join(&name);
            if path.is_dir() {
                sources(&path, found);
            } else if name.ends_with(".rs") {
                found.push((
                    path.display().to_string(),
                    fs::read_to_string(&path).unwrap(),
                ));
            }
        }
    }

    /// Code under a condition on two features may be in neither of the kernels
    /// that `lint` checks if it has to be quick.
    #[test]
    fn a_condition_of_the_kernel_names_one_feature() {
        let two = r#"#[cfg(all(test, feature = "a", not(feature = "b")))] #[cfg(feature = "a")]"#;
        let found: Vec<_> = conditions(two).into_iter().map(features).collect();
        assert_eq!(found, [vec!["a", "b"], vec!["a"]]);
        let attribute = r#"#[cfg_attr(not(feature = "a"), cfg(feature = "b"))]"#;
        let found: Vec<_> = conditions(attribute).into_iter().map(features).collect();
        assert_eq!(found, [vec!["b"], vec!["a"]]);

        let mut files = Vec::new();
        sources(&workspace_root().join("crates/kernel/src"), &mut files);
        let mut conditional = 0;
        for (path, text) in &files {
            for condition in conditions(text) {
                let named = features(condition).len();
                assert!(named < 2, "{path}: cfg({condition}) names two features");
                conditional += named;
            }
        }
        assert!(conditional > 100, "{conditional} conditions are too few");
    }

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
