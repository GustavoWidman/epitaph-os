//! How a shell ends: exit, errors, fatal signals and the EXIT trap. The
//! ERR trap runs after a command which fails.
use super::Shell;
use crate::redirect::Redirect;
use crate::{signal, sys, Expanded, Failure, Variables};
use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use unit::config::program::{Mode, Step, Test, Word};
use unit::value::Exit;

/// What sort of process a shell runs in. Bash unwinds each differently.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Script,
    Substitution,
    Subshell,
}

pub(super) struct Trap {
    body: Vec<Step>,
    errexit: bool,
}

impl<F, L> Shell<F, L>
where
    F: Fn(Test, &OsStr) -> bool,
    L: FnMut(Mode, &Expanded, &[Redirect], &mut Variables, &OsStr) -> Result<Exit, Failure>,
{
    pub(super) fn set_trap(&mut self, body: Option<&[Step]>, errexit: bool) -> Result<(), Failure> {
        self.trap = body.map(|body| Trap {
            body: body.to_vec(),
            errexit,
        });
        if self.trap.is_some() {
            signal::catch_fatal()?;
        }
        Ok(())
    }

    /// Leave the shell from here, with the locals and redirects in place.
    pub(super) fn exit(&mut self, code: i32) -> i32 {
        let code = self.run_trap(code);
        self.stopped = true;
        self.ended = true;
        code
    }

    /// The arguments of exit and return are only known now. A bad number
    /// does not end the shell, and a second one ends the line.
    pub(super) fn leave(&mut self, exit: bool, args: &[Word]) -> Result<i32, Failure> {
        let name = if exit { "exit" } else { "return" };
        let args = self.arguments(args)?;
        let args = args.strip_prefix(&[OsString::from("--")]).unwrap_or(&args);
        let code = match args {
            [] => self.status,
            [text, rest @ ..] => match crate::compare::integer(text) {
                Some(_) if !rest.is_empty() => {
                    self.discard = true;
                    return Err(Failure {
                        status: if self.substituted { 1 } else { 2 },
                        problem: format!("{name}: too many arguments"),
                    });
                }
                Some(code) => (code & 255) as i32,
                None => {
                    let text = text.to_string_lossy();
                    let _ = writeln!(io::stderr(), "{name}: {text}: numeric argument required");
                    if exit {
                        return Ok(2);
                    }
                    2
                }
            },
        };
        if exit {
            return Ok(self.exit(code));
        }
        self.returning = true;
        self.stopped = true;
        Ok(code)
    }

    /// Run the trap where Bash does: errors leave the functions first in
    /// some shells, but never the redirects around the command.
    pub(super) fn settle(
        &mut self,
        result: Result<i32, Failure>,
        before: i32,
    ) -> Result<i32, Failure> {
        if self.held {
            return result;
        }
        if let Some(signal) = signal::pending() {
            self.die(signal, before)?;
        }
        let errexit = self.trap.as_ref().is_some_and(|trap| trap.errexit);
        match result {
            Ok(code)
                if errexit
                    && self.stopped
                    && self.jump.is_none()
                    && !self.returning
                    && !self.ended =>
            {
                if self.kind != Kind::Subshell {
                    while !self.frames.is_empty() {
                        self.leave_function();
                    }
                }
                Ok(self.exit(code))
            }
            Err(error) if errexit && !self.discard => {
                let _ = writeln!(io::stderr(), "{}", error.problem);
                Ok(self.exit(error.status))
            }
            result => result,
        }
    }

    /// Run the ERR trap for a command which ended with this status. The
    /// trap does not change the status and does not run for itself.
    pub(super) fn catch(&mut self, code: i32) -> Result<i32, Failure> {
        if code == 0 {
            return Ok(code);
        }
        let Some(body) = self.error_trap.take() else {
            return Ok(code);
        };
        self.status = code;
        let last = self.sequence(&body)?;
        self.error_trap = Some(body);
        Ok(if self.stopped { last } else { code })
    }

    /// The status of a shell which has run all its steps.
    pub(super) fn finish(&mut self, result: Result<i32, Failure>) -> Result<i32, Failure> {
        if self.trap.is_none() {
            return result;
        }
        let code = result.unwrap_or_else(|error| {
            let _ = writeln!(io::stderr(), "{}", error.problem);
            error.status
        });
        Ok(self.exit(code))
    }

    fn run_trap(&mut self, code: i32) -> i32 {
        let Some(trap) = self.trap.take() else {
            return code;
        };
        self.status = code;
        self.stopped = false;
        self.discard = false;
        self.returning = false;
        self.jump = None;
        match self.sequence(&trap.body) {
            Ok(last) if self.stopped => last,
            Ok(_) => code,
            Err(error) => {
                let _ = writeln!(io::stderr(), "{}", error.problem);
                if trap.errexit {
                    error.status
                } else {
                    code
                }
            }
        }
    }

    /// End with a fatal signal. A second one does not wait for the trap.
    fn die(&mut self, signal: libc::c_int, before: i32) -> Result<(), Failure> {
        signal::release()?;
        signal::forget();
        // In a substitution, Bash hangs up its own process group first.
        if signal != libc::SIGHUP || self.kind != Kind::Substitution {
            self.run_trap(before);
        }
        signal::kill(signal)?;
        sys::exit(128 + signal)
    }
}
