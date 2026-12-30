//! `cargo xtask host`: every test that runs on the host, as CI runs them.

use std::cmp::Reverse;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;
use std::{iter, thread};

use regex::Regex;

use super::initramfs;
use crate::platform::Target;
use crate::utils::{run_command, run_for_output, side_by_side, workspace_root, Lane};

/// What CI gives a machine of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(crate) enum HostPart {
    /// The tests of the crates, which take the longest to build.
    Crates,
    /// Those of the service manager and of the NixOS systems, and all that
    /// needs a release build.
    Services,
}

/// The crate whose tests compare hundreds of service scripts with Bash, which
/// takes more than a minute on one CPU.
const SCRIPTS: &str = "service-script";

/// The service manager, which is in a workspace of its own.
const MANAGER: &str = "init";

/// A test of [`UNPACKER`] that unpacks the initramfs, for which the service
/// manager is built as for a release.
const UNPACKS: &str = "the_built_initramfs_runs_sh_through_busybox";
const UNPACKER: &str = "vfs";

/// The test programs that take longest, which start before the others: one of
/// them that starts last would run on alone.
const LONGEST: [&str; 4] = ["cairn", "ext4 failures", "handover", "nfs client"];

/// What looks at NixOS systems from outside: what the modules say of
/// configurations that no machine boots, a comparison of the units of two
/// versions of the modules, and a look for packages that the binary cache does
/// not have. Then which run of the checks a release believes, which images it
/// deletes, which checks a change needs and which a night, how long the tests of
/// a run took, and what `nix run` keeps of the images that it downloads.
const PYTHON: [&str; 9] = [
    "nixos/test_evaluation.py",
    "nixos/test_restarts.py",
    "nixos/test_cached.py",
    ".github/scripts/test_checked.py",
    ".github/scripts/test_nightly.py",
    ".github/scripts/test_old_images.py",
    ".github/scripts/test_plan.py",
    ".github/scripts/test_seconds.py",
    "apps/run/test_run.py",
];

/// Runs the tests of `part`, or all of them, or builds them alone if `no_run`.
/// With `names` it runs those of these crates and these scripts alone.
pub(crate) fn host(part: Option<HostPart>, names: &[String], no_run: bool) -> Result<(), String> {
    let mut lanes: Vec<Lane> = Vec::new();
    if part != Some(HostPart::Services) {
        if let Some(packages) = packages(names)? {
            lanes.push(Box::new(move || crates(&packages, no_run)));
        }
    }
    if part != Some(HostPart::Crates) {
        lanes.extend(services(names, no_run));
    }
    side_by_side(lanes)
}

/// Whether the tests called `name` are to run.
fn is_named(names: &[String], name: &str) -> bool {
    names.is_empty() || names.iter().any(|it| it == name)
}

/// The options that give cargo the packages of the first part, if it has any.
fn packages(names: &[String]) -> Result<Option<Vec<String>>, String> {
    if names.is_empty() {
        let without = ["kernel", "loader", SCRIPTS];
        let without = without.map(|package| format!("--exclude={package}"));
        let all = std::iter::once("--workspace".to_string());
        return Ok(Some(all.chain(without).collect()));
    }
    let (scripts, crates): (Vec<_>, Vec<_>) = names.iter().partition(|name| name.contains('/'));
    if let Some(unknown) = scripts.iter().find(|it| !PYTHON.contains(&it.as_str())) {
        return Err(format!("no test on the host is called {unknown}"));
    }
    let packages: Vec<String> = crates
        .into_iter()
        .filter(|name| ![SCRIPTS, MANAGER].contains(&name.as_str()))
        .map(|name| format!("--package={name}"))
        .collect();
    Ok((!packages.is_empty()).then_some(packages))
}

/// Runs as many test programs at once as there are CPUs, where cargo would run
/// one after the other.
fn crates(packages: &[String], no_run: bool) -> Result<(), String> {
    let all: Vec<&str> = packages.iter().map(String::as_str).collect();
    let action = "build the tests of the crates";
    let build = ["--no-run", "--message-format=json-render-diagnostics"];
    let built = run_for_output(&mut test(&[&all[..], &build].concat()), action)?;
    let mut programs = Program::listed(&String::from_utf8_lossy(&built));
    if programs.is_empty() {
        return Err("cargo names no test program".into());
    }
    if no_run {
        return Ok(());
    }
    // Without one cargo has no examples to run, and fails.
    let has_library = programs.iter().any(|program| program.is_library);
    let place = |program: &Program| LONGEST.iter().position(|name| *name == program.name);
    // The first is taken last.
    programs.sort_by_key(|program| Reverse(place(program).unwrap_or(LONGEST.len())));
    let programs = Mutex::new(programs);
    let next = || programs.lock().expect("nobody panics with it").pop();

    let mut lanes: Vec<Lane> = Vec::new();
    for _ in 0..thread::available_parallelism().map_or(1, usize::from) {
        lanes.push(Box::new(|| {
            let results = iter::from_fn(next).map(|program| program.run());
            let failures: Vec<String> = results.filter_map(Result::err).collect();
            match failures.is_empty() {
                true => Ok(()),
                false => Err(failures.join("; ")),
            }
        }));
    }
    if has_library {
        let docs = [&["--doc"], &all[..]].concat();
        lanes.push(Box::new(move || {
            cargo_test("examples in the documentation", &docs, false)
        }));
    }
    side_by_side(lanes)
}

/// A test program that cargo has built.
#[derive(Debug, PartialEq, Eq)]
struct Program {
    /// Its package, and which program of that it is unless it holds the tests
    /// in the package's own code.
    name: String,
    /// Where cargo would run it: the directory of its package.
    directory: PathBuf,
    path: PathBuf,
    is_library: bool,
}

impl Program {
    /// Those that cargo's messages name, a line of JSON each.
    fn listed(messages: &str) -> Vec<Program> {
        let artifact = Regex::new(concat!(
            r#"^\{"reason":"compiler-artifact",.*"manifest_path":"([^"]+)/Cargo\.toml","#,
            r#""target":\{"kind":\["([^"]+)"[^}]*"name":"([^"]+)"[^}]*\},"#,
            r#""profile":\{[^}]*"test":true\},.*"executable":"([^"]+)""#,
        ));
        let artifact = artifact.expect("the expression is right");
        let program = |line| {
            let (_, [directory, kind, name, path]) = artifact.captures(line)?.extract();
            let directory = PathBuf::from(directory);
            let package = directory.file_name()?.to_string_lossy();
            let name = match name.replace('_', "-") == package {
                true => package.into_owned(),
                false => format!("{package} {name}"),
            };
            Some(Program {
                name,
                directory,
                path: path.into(),
                is_library: !["bin", "test", "bench", "example"].contains(&kind),
            })
        };
        messages.lines().filter_map(program).collect()
    }

    fn run(&self) -> Result<(), String> {
        let mut command = Command::new(&self.path);
        command
            .current_dir(&self.directory)
            .env("CARGO_MANIFEST_DIR", &self.directory)
            .args(["--exact", "--skip", UNPACKS]);
        run_command(&mut command, &format!("tests of {}", self.name))
    }
}

fn services(names: &[String], no_run: bool) -> Vec<Lane<'_>> {
    let mut lanes: Vec<Lane> = Vec::new();
    if is_named(names, SCRIPTS) {
        lanes.push(Box::new(move || {
            cargo_test("tests of the service scripts", &["-p", SCRIPTS], no_run)
        }));
    }
    if is_named(names, UNPACKER) || is_named(names, MANAGER) {
        lanes.push(Box::new(move || {
            initramfs(Target::X86_64)?;
            let options = [
                "-p",
                UNPACKER,
                "--test",
                "initramfs",
                "--",
                "--exact",
                UNPACKS,
            ];
            cargo_test(UNPACKS, &options, no_run)
        }));
    }
    if is_named(names, MANAGER) {
        lanes.push(Box::new(move || {
            // A workspace of its own, which `--workspace` leaves out.
            let mut command = Command::new("cargo");
            command
                .current_dir(workspace_root().join("userspace/init"))
                .args(["test", "--locked"])
                .args(no_run.then_some("--no-run"));
            run_command(&mut command, "tests of the service manager")
        }));
    }
    if !no_run {
        lanes.push(Box::new(|| {
            for script in PYTHON.iter().filter(|script| is_named(names, script)) {
                let mut command = Command::new("python3");
                command.current_dir(workspace_root()).arg(script);
                run_command(&mut command, script)?;
            }
            Ok(())
        }));
    }
    lanes
}

fn cargo_test(action: &str, options: &[&str], no_run: bool) -> Result<(), String> {
    let no_run: &[&str] = if no_run { &["--no-run"] } else { &[] };
    // What follows a `--` goes to the tests.
    run_command(&mut test(&[no_run, options].concat()), action)
}

fn test(options: &[&str]) -> Command {
    let mut command = Command::new("cargo");
    command
        .current_dir(workspace_root())
        .args(["test", "--locked"])
        .args(options);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_a_crate_or_a_script() {
        let of = |names: &[&str]| {
            let names: Vec<String> = names.iter().map(|name| name.to_string()).collect();
            packages(&names)
        };
        let all = of(&[]).unwrap().unwrap();
        assert_eq!(all[..2], ["--workspace", "--exclude=kernel"]);
        let some = of(&["ext4", MANAGER, SCRIPTS, PYTHON[0], "vfs"]).unwrap();
        assert_eq!(some.unwrap(), ["--package=ext4", "--package=vfs"]);
        assert_eq!(of(&[MANAGER, PYTHON[1]]), Ok(None));
        assert!(of(&["ext4", "nixos/test_nothing.py"]).is_err());
    }

    #[test]
    fn the_programs_that_cargo_names() {
        let line = |kind: &str, target: &str, is_test: bool, executable: &str| {
            format!(
                r#"{{"reason":"compiler-artifact","package_id":"path+file:///w/crates/a-b#0.0.0","manifest_path":"/w/crates/a-b/Cargo.toml","target":{{"kind":["{kind}"],"crate_types":["lib"],"name":"{target}","test":true}},"profile":{{"opt_level":"2","test":{is_test}}},"features":[],"filenames":["/w/x"],"executable":{executable},"fresh":true}}"#
            )
        };
        let messages = [
            line("lib", "a_b", false, "null"),
            // What a test of the package runs.
            line("bin", "tool", false, r#""/w/target/tool""#),
            line("lib", "a_b", true, r#""/w/target/a_b-1""#),
            line("test", "reads", true, r#""/w/target/reads-2""#),
            r#"{"reason":"build-finished","success":true}"#.into(),
        ];
        let program = |name: &str, path: &str, is_library| Program {
            name: name.into(),
            directory: "/w/crates/a-b".into(),
            path: path.into(),
            is_library,
        };
        let wanted = [
            program("a-b", "/w/target/a_b-1", true),
            program("a-b reads", "/w/target/reads-2", false),
        ];
        assert_eq!(Program::listed(&messages.join("\n")), wanted);
    }
}
