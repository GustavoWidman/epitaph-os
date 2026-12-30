//! Programs that serve for as long as a test runs, and what asks them. Each has
//! its output in a file of `/run`, whose end a test that fails shows.

use std::fs::{self, File};
use std::process::{Child, Command, Output, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use cases::fail;
use cases::identity::must;

/// How long anything may take that they do.
pub const PATIENCE: Duration = Duration::from_secs(60);
const LOGS: &str = "/run";

/// Starts `command` as the one with `name`.
pub fn start(name: &str, command: &mut Command) -> Child {
    let log = format!("{LOGS}/{name}.log");
    let file = || must(File::options().create(true).append(true).open(&log), &log);
    command.stdin(Stdio::null()).stdout(file()).stderr(file());
    must(command.spawn(), name)
}

/// The one with `name` has not ended.
pub fn runs(name: &str, child: &mut Child) {
    if let Some(status) = must(child.try_wait(), name) {
        fail(format!("{name} has ended: {status}\n{}", logs()));
    }
}

/// Tries until it works, with `what` to wait for.
pub fn until<T>(what: &str, mut attempt: impl FnMut() -> Result<T, String>) -> T {
    let end = Instant::now() + PATIENCE;
    loop {
        match attempt() {
            Ok(value) => return value,
            Err(why) if Instant::now() > end => fail(format!("no {what}: {why}\n{}", logs())),
            Err(_) => sleep(Duration::from_millis(50)),
        }
    }
}

/// The end of what each of them said.
pub fn logs() -> String {
    let files = must(fs::read_dir(LOGS), LOGS).flatten();
    let mut paths: Vec<_> = files.map(|file| file.path()).collect();
    paths.retain(|path| path.extension().is_some_and(|it| it == "log"));
    paths.sort();
    let mut all = String::new();
    for path in paths {
        let text = fs::read(&path).unwrap_or_default();
        let text = String::from_utf8_lossy(&text);
        let lines: Vec<&str> = text.lines().collect();
        let end = &lines[lines.len().saturating_sub(25)..];
        all += &format!("== {}\n{}\n", path.display(), end.join("\n"));
    }
    all
}

/// What `program` prints, or what it said if it fails.
pub fn ask(program: &str, args: &[&str]) -> Result<String, String> {
    answer(Command::new(program).args(args))
}

/// The same of a `command` that runs as somebody else or somewhere else.
pub fn answer(command: &mut Command) -> Result<String, String> {
    let output = command.output();
    let Output {
        status,
        stdout,
        stderr,
    } = output.map_err(|why| format!("{command:?}: {why}"))?;
    let [out, err] = [stdout, stderr].map(|text| String::from_utf8_lossy(&text).into_owned());
    match status.success() {
        true => Ok(out),
        false => Err(format!("{command:?}: {status}\n{out}{err}")),
    }
}
