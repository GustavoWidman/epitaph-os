//! Run a folded wrapper with the service's credentials and locks in force.

mod arithmetic;
mod compare;
mod echo;
mod expand;
mod input;
mod machine;
mod printf;
mod process;
mod redirect;
mod signal;
mod tables;
mod test_args;
mod trace;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;

use redirect::Redirect;
pub use signal::default_sigpipe;
use unit::config::program::{Mode, Program, Test};
use unit::value::Exit;
use unit::words::Environment;

pub mod sys;

type Variables = BTreeMap<OsString, OsString>;

enum Expanded {
    External {
        path: String,
        argv: Vec<OsString>,
        tail: bool,
        /// Whether Bash counts the shell that the program replaces.
        counted: bool,
    },
    Echo(Vec<u8>),
    Noop,
}

const EXEC: i32 = 203;
/// The status the process ends with and what went wrong.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub status: i32,
    pub problem: String,
}

impl Failure {
    /// Tell what went wrong on the standard error of this moment. Later
    /// calls have nothing left to tell.
    fn report(&mut self) {
        let problem = std::mem::take(&mut self.problem);
        if !problem.is_empty() {
            let _ = writeln!(io::stderr(), "{problem}");
        }
    }
}

/// Adds what was being done and the status to an error.
trait Step<T> {
    fn step(self, status: i32, doing: impl FnOnce() -> String) -> Result<T, Failure>;
}

impl<T, E: std::fmt::Display> Step<T> for Result<T, E> {
    fn step(self, status: i32, doing: impl FnOnce() -> String) -> Result<T, Failure> {
        self.map_err(|error| Failure {
            status,
            problem: format!("{}: {error}", doing()),
        })
    }
}

/// Replaces this process with a program. Returns only if that fails.
pub fn execute<S: AsRef<OsStr>>(
    program: &str,
    arguments: &[S],
    environment: &BTreeMap<S, S>,
) -> Failure {
    let environment: Vec<OsString> = environment
        .iter()
        .map(|(name, value)| {
            let mut pair = name.as_ref().to_owned();
            pair.push("=");
            pair.push(value);
            pair
        })
        .collect();
    let error = sys::execve(program, arguments, &environment);
    Failure {
        // The shell tells a file that is not there from one it cannot run.
        status: if error.kind() == io::ErrorKind::NotFound {
            127
        } else {
            126
        },
        problem: format!("run {program}: {error}"),
    }
}

/// A manager environment change can introduce shell startup code or
/// special variables that the build never saw.
pub fn ordinary_environment(environment: &Environment) -> bool {
    !environment.iter().any(|(key, value)| {
        key.starts_with("BASH_")
            || matches!(
                key.as_str(),
                "ENV"
                    | "BASHOPTS"
                    | "SHELLOPTS"
                    | "POSIXLY_CORRECT"
                    | "POSIX_PEDANTIC"
                    | "EXECIGNORE"
                    | "CDPATH"
                    | "GLOBIGNORE"
                    | "GLOBSORT"
                    | "IFS"
                    | "PWD"
                    | "OLDPWD"
                    | "PS4"
            )
            // Bash resets a level it cannot read or that gets too high.
            || key == "SHLVL" && level(value).is_none()
    })
}

/// How many shells the process is in, if the next one just counts on.
fn level(value: &str) -> Option<u32> {
    (value.len() <= 3 && value.bytes().all(|b| b.is_ascii_digit()))
        .then(|| value.parse().ok())?
        .filter(|&level| level < 999)
}

/// Run in a single-threaded service child which will exec or exit.
pub fn run<S: Into<OsString>>(
    program: &Program,
    env: impl IntoIterator<Item = (S, S)>,
) -> Result<i32, Failure> {
    run_named(program, env, "bash")
}

pub fn run_named<S: Into<OsString>>(
    program: &Program,
    env: impl IntoIterator<Item = (S, S)>,
    name: &str,
) -> Result<i32, Failure> {
    signal::inherit()?;
    let mut env: Variables = env.into_iter().map(|(k, v)| (k.into(), v.into())).collect();
    // Bash resets an inherited IFS to its default at startup.
    env.remove(OsStr::new("IFS"));
    let cwd = std::env::current_dir().step(EXEC, || "get working directory".into())?;
    env.insert("PWD".into(), cwd.into_os_string());
    let outside = env
        .get(OsStr::new("SHLVL"))
        .and_then(|value| level(value.to_str()?))
        .unwrap_or(0);
    machine::run(
        program,
        env,
        name,
        test,
        |mode, command, redirects, env, tmp| {
            let Expanded::External {
                path,
                argv,
                tail,
                counted,
            } = command
            else {
                return Ok(Exit::Status(match command {
                    Expanded::Echo(text) => echo(text),
                    _ => 0,
                }));
            };
            let explicit = matches!(mode, Mode::Exec | Mode::TryExec);
            // Bash decrements SHLVL when a command replaces its shell.
            // Only an explicit exec omits the command path in _.
            if explicit {
                env.remove(OsStr::new("_"));
            } else {
                env.insert("_".into(), path.into());
            }
            let level = outside + u32::from(!explicit && *counted);
            env.insert("SHLVL".into(), level.to_string().into());
            if explicit || *tail {
                return Err(execute(path, argv, env));
            }
            launch(path, argv, redirects, env, tmp)
        },
    )
}

fn echo(text: &[u8]) -> i32 {
    if let Err(error) = sys::write_all(1, text) {
        // A broken pipe may be a signal which ends the shell.
        if signal::pending().is_none() {
            let _ = writeln!(io::stderr(), "echo: {error}");
        }
        return 1;
    }
    0
}

fn test(op: Test, path: &OsStr) -> bool {
    let mode = match op {
        Test::Link => return fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink()),
        Test::Exists => return fs::metadata(path).is_ok(),
        Test::File => return fs::metadata(path).is_ok_and(|m| m.is_file()),
        Test::Directory => return fs::metadata(path).is_ok_and(|m| m.is_dir()),
        Test::Nonempty => return fs::metadata(path).is_ok_and(|m| m.len() > 0),
        Test::Read => libc::R_OK,
        Test::Write => libc::W_OK,
        Test::Execute => libc::X_OK,
    };
    let path = sys::native_string(path);
    // SAFETY: path is a live NUL-terminated string. Use the IDs Bash tests.
    unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), mode, libc::AT_EACCESS) == 0 }
}

/// Whether an interrupt ended a child.
fn interrupted(exit: Exit) -> bool {
    matches!(
        exit,
        Exit::Signal {
            signal: libc::SIGINT,
            ..
        }
    )
}

fn launch(
    path: &str,
    argv: &[OsString],
    redirects: &[Redirect],
    env: &Variables,
    tmp: &OsStr,
) -> Result<Exit, Failure> {
    // The pipe tells a failure of the interpreter in the child from the
    // status of a command. It closes when the program starts.
    let (reader, writer) = sys::pipe().step(EXEC, || format!("make exec pipe for {path}"))?;
    let writer = redirect::protect(writer, redirects).step(EXEC, || "move exec pipe".into())?;
    signal::defer()?;
    // SAFETY: the service process is single-threaded and exits without unwinding.
    let pid = sys::check(unsafe { libc::fork() }).step(EXEC, || format!("fork for {path}"))?;
    if pid == 0 {
        drop(reader);
        // Only the waiting parent defers SIGINT. Opening a FIFO or
        // writing a builtin can block before any exec resets the handler.
        if let Err(failure) = signal::reset() {
            let _ = sys::write_all(writer.as_raw_fd(), b"!");
            let _ = writeln!(io::stderr(), "{}", failure.problem);
            sys::exit(EXEC);
        }
        if let Err(error) = redirect::apply(redirects, tmp) {
            let _ = writeln!(io::stderr(), "redirection: {error}");
            sys::exit(1);
        }
        let failure = execute(path, argv, env);
        let _ = writeln!(io::stderr(), "{}", failure.problem);
        sys::exit(failure.status);
    }
    drop(writer);
    // Close the last private descriptor as soon as exec succeeds. The
    // service may be waiting on this command for a long time.
    let mut reader = fs::File::from(reader);
    let failed = sys::retry(|| reader.read(&mut [0u8]));
    drop(reader);
    let exit = signal::wait(pid).step(EXEC, || format!("wait for {path}"))?;
    signal::resume(interrupted(exit))?;
    if failed.step(EXEC, || format!("read exec status for {path}"))? != 0 {
        return Err(Failure {
            status: EXEC,
            problem: format!("could not run {path}"),
        });
    }
    Ok(exit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_of_programs_that_do_not_run() {
        let run = |path| execute::<&str>(path, &[path], &BTreeMap::new()).status;
        assert_eq!(run("/missing/program"), 127);
        assert_eq!(run("/"), 126);
    }

    #[test]
    fn environment_of_an_ordinary_shell() {
        for (name, value, expected) in [
            ("HOME", "/", true),
            ("SHLVL", "1", true),
            ("SHLVL", "998", true),
            ("SHLVL", "999", false),
            ("SHLVL", "-1", false),
            ("SHLVL", "", false),
            ("PWD", "/", false),
            ("BASH_ENV", "", false),
        ] {
            let environment = Environment::from([(name.into(), value.into())]);
            assert_eq!(
                ordinary_environment(&environment),
                expected,
                "{name}={value}"
            );
        }
    }
}
