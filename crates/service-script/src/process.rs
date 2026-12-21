//! Subshells, substitutions and concurrent pipeline members.
use super::machine::status;
use super::{interrupted, signal, sys, Failure, Step as _, EXEC};
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use unit::config::program::Step;
use unit::value::Exit;

/// A child which writes into a pipe, and the path from which the command
/// of the substitution reads. Nothing waits for it.
pub(super) struct Substitution {
    reader: OwnedFd,
    pid: unit::manager::Pid,
}

impl Substitution {
    pub(super) fn start(run: impl FnOnce() -> Result<i32, Failure>) -> Result<Self, Failure> {
        let (reader, writer) = sys::pipe().step(EXEC, || "substitution pipe".into())?;
        let reader = sys::dup_highest(reader).step(EXEC, || "substitution pipe".into())?;
        // SAFETY: just like for a subshell, the child ends without
        // unwinding the caller.
        let pid = sys::check(unsafe { libc::fork() }).step(EXEC, || "fork shell".into())?;
        if pid == 0 {
            drop(reader);
            let result = signal::ignore_interrupts().and_then(|()| {
                super::redirect::duplicate(writer.as_raw_fd(), 1)
                    .step(EXEC, || "substitution stdout".into())?;
                drop(writer);
                run()
            });
            finish(result);
        }
        Ok(Self { reader, pid })
    }

    pub(super) fn path(&self) -> std::ffi::OsString {
        format!("/dev/fd/{}", self.reader.as_raw_fd()).into()
    }
}

impl Drop for Substitution {
    fn drop(&mut self) {
        // It may still run. Then whoever adopts it will reap it.
        let _ = sys::reap(self.pid);
    }
}

fn finish(result: Result<i32, Failure>) -> ! {
    match result {
        Ok(code) => sys::exit(code),
        Err(error) => {
            let _ = writeln!(io::stderr(), "{}", error.problem);
            sys::exit(error.status)
        }
    }
}

pub(super) fn child(
    capture: bool,
    run: impl FnOnce() -> Result<i32, Failure>,
) -> Result<(i32, Vec<u8>), Failure> {
    let pipe = capture
        .then(sys::pipe)
        .transpose()
        .step(EXEC, || "capture pipe".into())?;
    // An interrupt can end the shell while it reads the output.
    if !capture {
        signal::defer()?;
    }
    // SAFETY: just like an ordinary command, the child is single-threaded
    // and terminates with execve or _exit, without unwinding the caller.
    let pid = sys::check(unsafe { libc::fork() }).step(EXEC, || "fork shell".into())?;
    if pid == 0 {
        let result = (|| {
            signal::reset()?;
            if let Some((reader, writer)) = pipe {
                drop(reader);
                super::redirect::duplicate(writer.as_raw_fd(), 1)
                    .step(EXEC, || "capture stdout".into())?;
            }
            run()
        })();
        finish(result);
    }
    // Drain before waiting. A substitution may fill many pipe buffers.
    let output = pipe.map(|(reader, writer)| {
        drop(writer);
        signal::drain(fs::File::from(reader))
    });
    let bytes = output
        .transpose()
        .step(EXEC, || "read capture".into())?
        .unwrap_or_default();
    if capture {
        signal::defer()?;
    }
    let result = signal::wait(pid).step(EXEC, || "wait for shell".into())?;
    signal::resume(interrupted(result))?;
    Ok((status(result), bytes))
}

/// Keep just the previous read end in the parent. All members start
/// before the first wait, even when a pipe fills during startup.
pub(super) fn pipeline(
    pipefail: bool,
    members: &[Vec<Step>],
    mut run: impl FnMut(&[Step]) -> Result<i32, Failure>,
) -> Result<i32, Failure> {
    let mut pids = Vec::new();
    let mut input: Option<OwnedFd> = None;
    signal::defer()?;
    let launched = (|| {
        for (i, member) in members.iter().enumerate() {
            let pipe = (i + 1 < members.len())
                .then(sys::pipe)
                .transpose()
                .step(EXEC, || "pipeline pipe".into())?;
            // SAFETY: the service interpreter is single-threaded. Each
            // child exits or execs without unwinding into its parent.
            let pid = sys::check(unsafe { libc::fork() }).step(EXEC, || "fork pipeline".into())?;
            if pid == 0 {
                let result = (|| {
                    signal::reset()?;
                    if let Some(reader) = input.take() {
                        super::redirect::duplicate(reader.as_raw_fd(), 0)
                            .step(EXEC, || "pipeline stdin".into())?;
                    }
                    if let Some((reader, writer)) = pipe {
                        drop(reader);
                        super::redirect::duplicate(writer.as_raw_fd(), 1)
                            .step(EXEC, || "pipeline stdout".into())?;
                    }
                    run(member)
                })();
                finish(result);
            }
            pids.push(pid);
            input = pipe.map(|(reader, _)| reader);
        }
        Ok::<_, Failure>(())
    })();
    drop(input);
    let mut code = 0;
    let mut killed = false;
    let mut failure = launched.err();
    for pid in pids {
        if failure.is_some() {
            let _ = sys::kill(pid, libc::SIGKILL);
        }
        match signal::wait(pid).step(EXEC, || "wait for pipeline".into()) {
            Ok(exit) => {
                killed |= interrupted(exit);
                if !pipefail || exit != Exit::SUCCESS {
                    code = status(exit);
                }
            }
            // The members outlive a shell which a signal ends.
            Err(error) if signal::pending().is_some() => return Err(error),
            Err(error) => failure = Some(error),
        }
    }
    signal::resume(killed)?;
    failure.map_or(Ok(code), Err)
}
