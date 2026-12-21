//! Run a folded wrapper with the service's credentials and locks in force.

use std::fs;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};

use unit::config::program::{Mode, Program, Test};
use unit::value::Exit;
use unit::words::Environment;

use super::{execute, Failure, Step, EXEC};
use crate::sys;

/// A manager environment change can introduce shell startup code or
/// special variables that the build never saw.
pub(super) fn ordinary_environment(environment: &Environment) -> bool {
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

pub(super) fn run(program: &Program, mut env: Environment) -> Result<i32, Failure> {
    program.assign(&mut env);
    let cwd = std::env::current_dir().step(EXEC, || "get working directory".into())?;
    env.insert("PWD".into(), cwd.to_string_lossy().into_owned());
    program.run(test, |mode, path, argv| {
        // Bash increments SHLVL on entry and undoes it on explicit exec.
        if mode == Mode::Exec {
            env.remove("_");
            env.insert("SHLVL".into(), "0".into());
            return Err(execute(path, argv, &env));
        }
        env.insert("_".into(), path.into());
        env.insert("SHLVL".into(), "1".into());
        launch(path, argv, &env)
    })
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

fn launch(path: &str, argv: &[String], env: &Environment) -> Result<Exit, Failure> {
    // A program can itself exit 203. Distinguish that from an exec error
    // even for commands whose ordinary failures are ignored.
    let (reader, writer) = sys::pipe().step(EXEC, || format!("make exec pipe for {path}"))?;
    INTERRUPTED.store(false, Ordering::Relaxed);
    on_interrupt(interrupt as *const () as libc::sighandler_t)?;
    // SAFETY: the service process is single-threaded and exits without unwinding.
    let pid = sys::check(unsafe { libc::fork() }).step(EXEC, || format!("fork for {path}"))?;
    if pid == 0 {
        // Exec resets caught signals to their default action.
        let failure = execute(path, argv, env);
        let _ = sys::write_all(writer.as_raw_fd(), b"!");
        eprintln!("{}", failure.problem);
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
    if matches!(
        exit,
        Exit::Signal {
            signal: libc::SIGINT,
            ..
        }
    ) && INTERRUPTED.load(Ordering::Relaxed)
    {
        sys::kill(std::process::id() as _, libc::SIGINT).step(EXEC, || "re-raise SIGINT".into())?;
    }
    if failed.step(EXEC, || format!("read exec status for {path}"))? != 0 {
        return Err(Failure {
            status: EXEC,
            problem: format!("could not run {path}"),
        });
    }
    Ok(exit)
}
