//! Run a folded wrapper with the service's credentials and locks in force.

mod arithmetic;
mod echo;
mod expand;
mod input;
mod machine;
mod printf;
mod process;
mod redirect;
mod test_args;
mod trace;

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use unit::config::program::{Mode, Program, Test};
use unit::value::Exit;
use unit::words::Environment;

pub mod sys;

type Variables = BTreeMap<OsString, OsString>;
type Redirect = unit::config::program::Redirect<OsString>;

enum Expanded {
    External {
        path: String,
        argv: Vec<OsString>,
        tail: bool,
    },
    Echo(Vec<u8>),
    Noop,
}

const EXEC: i32 = 203;
/// The status the process ends with and what went wrong.
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub status: i32,
    pub problem: String,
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
        status: EXEC,
        problem: format!("run {program}: {error}"),
    }
}

/// A manager environment change can introduce shell startup code or
/// special variables that the build never saw.
pub fn ordinary_environment(environment: &Environment) -> bool {
    !environment.keys().any(|key| {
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
                    | "SHLVL"
                    | "PS4"
            )
    })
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
    let mut env: Variables = env.into_iter().map(|(k, v)| (k.into(), v.into())).collect();
    // Bash resets an inherited IFS to its default at startup.
    env.remove(OsStr::new("IFS"));
    let cwd = std::env::current_dir().step(EXEC, || "get working directory".into())?;
    env.insert("PWD".into(), cwd.into_os_string());
    machine::run(
        program,
        env,
        name,
        test,
        |mode, command, redirects, env, tmp| {
            let Expanded::External { path, argv, tail } = command else {
                let saved = match redirect::save(redirects, tmp) {
                    Ok(saved) => saved,
                    Err(error) => {
                        let _ = writeln!(io::stderr(), "redirection: {error}");
                        return Ok(Exit::Status(1));
                    }
                };
                let code = if let Expanded::Echo(text) = command {
                    echo(text)
                } else {
                    0
                };
                saved
                    .restore()
                    .step(EXEC, || "restore descriptors".into())?;
                return Ok(Exit::Status(code));
            };
            let explicit = matches!(mode, Mode::Exec | Mode::TryExec);
            if explicit || *tail {
                // A failed redirect on a conditional exec can resume this
                // shell, including its original environment and descriptors.
                if mode == Mode::TryExec {
                    if let Err(error) = redirect::try_exec(redirects, tmp) {
                        let _ = writeln!(io::stderr(), "redirection: {error}");
                        return Ok(Exit::Status(1));
                    }
                } else if !redirect(redirects, tmp) {
                    return Ok(Exit::Status(1));
                }
            }
            // Bash decrements SHLVL when a command replaces its shell.
            // Only an explicit exec omits the command path in _.
            if explicit {
                env.remove(OsStr::new("_"));
            } else {
                env.insert("_".into(), path.into());
            }
            let level = if explicit || *tail { "0" } else { "1" };
            env.insert("SHLVL".into(), level.into());
            if explicit || *tail {
                return Err(execute(path, argv, env));
            }
            launch(path, argv, redirects, env, tmp)
        },
    )
}

fn echo(text: &[u8]) -> i32 {
    if let Err(error) = sys::write_all(1, text) {
        let _ = writeln!(io::stderr(), "echo: {error}");
        return 1;
    }
    0
}

fn redirect(redirects: &[Redirect], tmp: &OsStr) -> bool {
    if let Err(error) = redirect::apply(redirects, tmp) {
        let _ = writeln!(io::stderr(), "redirection: {error}");
        return false;
    }
    true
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

// Bash defers an interrupt while a foreground command has the terminal.
// A command may handle it and finish normally. A signal sent to the
// command alone is just status 130, like any other signalled exit.
static INTERRUPTED: AtomicBool = AtomicBool::new(false);

extern "C" fn interrupt(_: libc::c_int) {
    INTERRUPTED.store(true, Ordering::Relaxed);
}

pub fn default_sigpipe() -> Result<(), Failure> {
    disposition(libc::SIGPIPE, libc::SIG_DFL)
}

fn on_interrupt(handler: libc::sighandler_t) -> Result<(), Failure> {
    disposition(libc::SIGINT, handler)
}

fn disposition(signal: libc::c_int, handler: libc::sighandler_t) -> Result<(), Failure> {
    // SAFETY: the only handler installed is a signal-safe C function
    // with static lifetime. SIG_DFL restores the inherited default.
    if unsafe { libc::signal(signal, handler) } == libc::SIG_ERR {
        return Err(Failure {
            status: EXEC,
            problem: format!("set signal disposition: {}", io::Error::last_os_error()),
        });
    }
    Ok(())
}

fn launch(
    path: &str,
    argv: &[OsString],
    redirects: &[Redirect],
    env: &Variables,
    tmp: &OsStr,
) -> Result<Exit, Failure> {
    // A program can itself exit 203. Distinguish that from an exec error
    // even for commands whose ordinary failures are ignored.
    let (reader, writer) = sys::pipe().step(EXEC, || format!("make exec pipe for {path}"))?;
    let writer = redirect::protect(writer, redirects).step(EXEC, || "move exec pipe".into())?;
    INTERRUPTED.store(false, Ordering::Relaxed);
    on_interrupt(interrupt as *const () as libc::sighandler_t)?;
    // SAFETY: the service process is single-threaded and exits without unwinding.
    let pid = sys::check(unsafe { libc::fork() }).step(EXEC, || format!("fork for {path}"))?;
    if pid == 0 {
        drop(reader);
        // Only the waiting parent defers SIGINT. Opening a FIFO or
        // writing a builtin can block before any exec resets the handler.
        if let Err(failure) = on_interrupt(libc::SIG_DFL) {
            let _ = sys::write_all(writer.as_raw_fd(), b"!");
            let _ = writeln!(io::stderr(), "{}", failure.problem);
            sys::exit(EXEC);
        }
        if !redirect(redirects, tmp) {
            sys::exit(1);
        }
        let failure = execute(path, argv, env);
        let _ = sys::write_all(writer.as_raw_fd(), b"!");
        let _ = writeln!(io::stderr(), "{}", failure.problem);
        sys::exit(EXEC);
    }
    drop(writer);
    // Close the last private descriptor as soon as exec succeeds. The
    // service may be waiting on this command for a long time.
    let mut reader = fs::File::from(reader);
    let failed = sys::retry(|| reader.read(&mut [0u8]));
    drop(reader);
    let exit = sys::wait_child(pid).step(EXEC, || format!("wait for {path}"))?;
    on_interrupt(libc::SIG_DFL)?;
    if let Exit::Signal { signal, .. } = exit {
        if signal == libc::SIGINT && INTERRUPTED.load(Ordering::Relaxed) {
            sys::kill(std::process::id() as _, signal)
                .step(EXEC, || format!("re-raise signal {signal}"))?;
        }
    }
    if failed.step(EXEC, || format!("read exec status for {path}"))? != 0 {
        return Err(Failure {
            status: EXEC,
            problem: format!("could not run {path}"),
        });
    }
    Ok(exit)
}
