//! What a process that ends leaves its parent as its status.

use std::process::Command;

use cases::{fail, sys};

fn exit_code(program: &str, args: &[&str]) -> Option<i32> {
    match Command::new(program).args(args).status() {
        Ok(status) => status.code(),
        Err(err) => fail(format!("could not run {program}: {err}")),
    }
}

/// A process has ended with its own status once it lets go of its files, so a
/// signal its parent sends on seeing that changes nothing.
fn outlasts_a_kill() {
    for _ in 0..200 {
        let (from, to) = sys::pipe_pair();
        let pid = sys::spawn(|| 7);
        // SAFETY: plain libc calls on a descriptor of this process and a
        // child that nothing has waited for.
        unsafe { sys::close(to) };
        let left = sys::read_to_end(from).map(|bytes| bytes.len());
        unsafe { sys::kill(pid, sys::SIGKILL) };
        unsafe { sys::close(from) };
        let code = sys::exit_code(sys::wait(pid));
        if !matches!((&left, code), (Ok(0), Some(7))) {
            fail(format!(
                "a process killed as it ended left {left:?} and {code:?}"
            ));
        }
    }
}

fn main() {
    outlasts_a_kill();
    for (program, args, expected) in [
        ("/bin/sh", &["-c", "exit 7"][..], 7),
        ("/bin/true", &[][..], 0),
        ("/bin/false", &[][..], 1),
    ] {
        let code = exit_code(program, args);
        if code != Some(expected) {
            fail(format!(
                "{program} {args:?} exited with {code:?}, expected {expected}"
            ));
        }
    }
}
