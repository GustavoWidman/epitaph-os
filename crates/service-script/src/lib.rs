//! Run a folded wrapper with the service's credentials and locks in force.

mod redirect;

use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use unit::config::program::{Command, Mode, Program, Redirect, Test};
use unit::value::Exit;
use unit::words::Environment;

pub mod sys;
const EXEC: i32 = 203;
/// The status the process ends with and what went wrong.
#[derive(Debug)]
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
pub fn execute(program: &str, arguments: &[String], environment: &Environment) -> Failure {
    let environment: Vec<String> = environment
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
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
            )
    })
}

pub fn run(program: &Program, mut env: Environment) -> Result<i32, Failure> {
    program.assign(&mut env);
    let tmp = program
        .binding("TMPDIR")
        .or_else(|| env.get("TMPDIR").map(String::as_str))
        .unwrap_or("/tmp")
        .to_owned();
    let cwd = std::env::current_dir().step(EXEC, || "get working directory".into())?;
    env.insert("PWD".into(), cwd.to_string_lossy().into_owned());
    program.run(test, |mode, command, redirects| {
        if let Command::Echo(text) = command {
            if redirects.is_empty() {
                return Ok(Exit::Status(echo(text)));
            }
        }
        // Bash increments SHLVL on entry and undoes it on explicit exec.
        if let Command::External(path, argv) = command {
            if mode == Mode::Exec {
                env.remove("_");
                env.insert("SHLVL".into(), "0".into());
                if !redirect(redirects, &tmp) {
                    return Ok(Exit::Status(1));
                }
                return Err(execute(path, argv, &env));
            }
            env.insert("_".into(), path.into());
            env.insert("SHLVL".into(), "1".into());
        }
        launch(command, redirects, &env, &tmp)
    })
}

fn echo(text: &str) -> i32 {
    if let Err(error) = sys::write_all(1, text.as_bytes()) {
        let _ = writeln!(io::stderr(), "echo: {error}");
        return 1;
    }
    0
}

fn redirect(redirects: &[Redirect], tmp: &str) -> bool {
    if let Err(error) = redirect::apply(redirects, tmp) {
        let _ = writeln!(io::stderr(), "redirection: {error}");
        return false;
    }
    true
}

fn test(op: Test, path: &str) -> bool {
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
    let path = sys::c_string(path);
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

fn on_interrupt(handler: libc::sighandler_t) -> Result<(), Failure> {
    // SAFETY: the only handler installed is a signal-safe C function
    // with static lifetime. SIG_DFL restores the inherited default.
    if unsafe { libc::signal(libc::SIGINT, handler) } == libc::SIG_ERR {
        return Err(Failure {
            status: EXEC,
            problem: format!("set SIGINT disposition: {}", io::Error::last_os_error()),
        });
    }
    Ok(())
}

fn launch(
    command: &Command,
    redirects: &[Redirect],
    env: &Environment,
    tmp: &str,
) -> Result<Exit, Failure> {
    let path = match command {
        Command::External(path, _) => path.as_str(),
        Command::Echo(_) => "echo",
        Command::Noop => ":",
    };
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
        let failure = match command {
            Command::External(_, argv) => execute(path, argv, env),
            Command::Noop => sys::exit(0),
            Command::Echo(text) => sys::exit(echo(text)),
        };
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
        // Bash runs builtins in the shell itself. A fatal signal during
        // one also ends the service process, even with an ignored status.
        if !matches!(command, Command::External(..))
            || (signal == libc::SIGINT && INTERRUPTED.load(Ordering::Relaxed))
        {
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
