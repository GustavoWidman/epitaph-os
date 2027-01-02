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

/// A test of [`UNPACKER`] that unpacks the initramfs, for which the service
/// manager is built as for a release.
const UNPACKS: &str = "the_built_initramfs_runs_sh_through_busybox";
const UNPACKER: &str = "vfs";

/// The test programs that take longest, which start before the others: one of
/// them that starts last would run on alone.
const LONGEST: [&str; 4] = ["cairn", "ext4 failures", "handover", "nfs client"];

/// What the names of the tests contain that take minutes each.
const LONG: &str = "long_";

/// What looks at NixOS systems from outside: what the modules say of
/// configurations that no machine boots, a comparison of the units of two
/// versions of the modules, and a look for packages that the binary cache does
/// not have. Then which images a release deletes, and what `nix run` keeps of
/// those that it downloads.
const PYTHON: [&str; 5] = [
    "nixos/test_evaluation.py",
    "nixos/test_restarts.py",
    "nixos/test_cached.py",
    ".github/scripts/test_old_images.py",
    "apps/run/test_run.py",
];

/// The packages of the first part.
const CRATES: [&str; 4] = [
    "--workspace",
    "--exclude=kernel",
    "--exclude=loader",
    "--exclude=service-script",
];

/// Runs the tests of `part`, or all of them, or builds them alone if `no_run`.
/// Those of the crates that take minutes each run only if `long`, and without
/// the others.
pub(crate) fn host(part: Option<HostPart>, long: bool, no_run: bool) -> Result<(), String> {
    let mut lanes: Vec<Lane> = Vec::new();
    if part != Some(HostPart::Services) {
        lanes.push(Box::new(move || crates(long, no_run)));
    }
    if part != Some(HostPart::Crates) && !long {
        lanes.extend(services(no_run));
    }
    side_by_side(lanes)
}

/// Runs as many test programs at once as there are CPUs, where cargo would run
/// one after the other.
fn crates(long: bool, no_run: bool) -> Result<(), String> {
    let action = "build the tests of the crates";
    let build = ["--no-run", "--message-format=json-render-diagnostics"];
    let built = run_for_output(&mut test(&[&CRATES[..], &build].concat()), action)?;
    let mut programs = Program::listed(&String::from_utf8_lossy(&built));
    if programs.is_empty() {
        return Err("cargo names no test program".into());
    }
    if no_run {
        return Ok(());
    }
    let place = |program: &Program| LONGEST.iter().position(|name| *name == program.name);
    // The first is taken last.
    programs.sort_by_key(|program| Reverse(place(program).unwrap_or(LONGEST.len())));
    let programs = Mutex::new(programs);
    let next = || programs.lock().expect("nobody panics with it").pop();

    let mut lanes: Vec<Lane> = Vec::new();
    for _ in 0..thread::available_parallelism().map_or(1, usize::from) {
        lanes.push(Box::new(|| {
            let results = iter::from_fn(next).map(|program| program.run(long));
            let failures: Vec<String> = results.filter_map(Result::err).collect();
            match failures.is_empty() {
                true => Ok(()),
                false => Err(failures.join("; ")),
            }
        }));
    }
    if !long {
        let docs = [&["--doc"], &CRATES[..]].concat();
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
}

impl Program {
    /// Those that cargo's messages name, a line of JSON each.
    fn listed(messages: &str) -> Vec<Program> {
        let artifact = Regex::new(concat!(
            r#"^\{"reason":"compiler-artifact",.*"manifest_path":"([^"]+)/Cargo\.toml","#,
            r#""target":\{[^}]*"name":"([^"]+)"[^}]*\},"#,
            r#""profile":\{[^}]*"test":true\},.*"executable":"([^"]+)""#,
        ));
        let artifact = artifact.expect("the expression is right");
        let program = |line| {
            let (_, [directory, name, path]) = artifact.captures(line)?.extract();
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
            })
        };
        messages.lines().filter_map(program).collect()
    }

    fn run(&self, long: bool) -> Result<(), String> {
        let mut command = Command::new(&self.path);
        command
            .current_dir(&self.directory)
            .env("CARGO_MANIFEST_DIR", &self.directory)
            .args(["--skip", UNPACKS])
            .args(match long {
                true => ["--ignored", LONG].as_slice(),
                false => &["--exact"],
            });
        run_command(&mut command, &format!("tests of {}", self.name))
    }
}

fn services(no_run: bool) -> Vec<Lane<'static>> {
    let mut lanes: Vec<Lane> = vec![
        Box::new(move || cargo_test("tests of the service scripts", &["-p", SCRIPTS], no_run)),
        Box::new(move || {
            initramfs(Target::X86_64)?;
            let program = ["-p", UNPACKER, "--test", "initramfs"];
            let options = [&program[..], &["--", "--exact", UNPACKS]].concat();
            cargo_test(UNPACKS, &options, no_run)
        }),
        // Each of these two is a workspace of its own.
        Box::new(move || {
            let test = ["test", "--locked"];
            apart("the service manager", "userspace/init", &test, no_run)
        }),
        Box::new(move || {
            let test = ["test", "--locked", "--example", "vectors"];
            apart("the translator", "userspace/translator", &test, no_run)
        }),
    ];
    if !no_run {
        lanes.push(Box::new(|| {
            for script in PYTHON {
                let mut command = Command::new("python3");
                command.current_dir(workspace_root()).arg(script);
                run_command(&mut command, script)?;
            }
            Ok(())
        }));
    }
    lanes
}

/// Runs the tests of `what`, the workspace in the directory `dir`.
fn apart(what: &str, dir: &str, test: &[&str], no_run: bool) -> Result<(), String> {
    let mut command = Command::new("cargo");
    command
        .current_dir(workspace_root().join(dir))
        .args(test)
        .args(no_run.then_some("--no-run"));
    run_command(&mut command, &format!("tests of {what}"))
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
        let program = |name: &str, path: &str| Program {
            name: name.into(),
            directory: "/w/crates/a-b".into(),
            path: path.into(),
        };
        let wanted = [
            program("a-b", "/w/target/a_b-1"),
            program("a-b reads", "/w/target/reads-2"),
        ];
        assert_eq!(Program::listed(&messages.join("\n")), wanted);
    }
}
