//! External commands and their diagnostics.

use std::io::{self, Write};
use std::process::{Command, ExitStatus};
use std::sync::mpsc;
use std::thread;

/// Runs a command with the terminal's input and output.
pub(crate) fn run_command(command: &mut Command, action: &str) -> Result<(), String> {
    check(command.status(), action)
}

/// Runs two independent commands at once, in the terminal's process group so
/// that `^C` ends both. Prints what each says when it is over, and returns
/// the first failure.
pub(crate) fn run_pair(commands: [(&mut Command, &str); 2]) -> Result<(), String> {
    thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        for (command, action) in commands {
            let tx = tx.clone();
            scope.spawn(move || {
                let _ = tx.send((action, command.output()));
            });
        }
        drop(tx);
        let mut result = Ok(());
        for (action, output) in rx {
            let status = output.map(|output| {
                let _ = io::stdout().write_all(&output.stdout);
                let _ = io::stderr().write_all(&output.stderr);
                output.status
            });
            result = result.and(check(status, action));
        }
        result
    })
}

fn check(status: io::Result<ExitStatus>, action: &str) -> Result<(), String> {
    let status = status.map_err(|err| format!("failed to start {action}: {err}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("{action} failed with {status}"))
    }
}
