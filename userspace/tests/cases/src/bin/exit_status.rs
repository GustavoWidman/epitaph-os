use std::process::Command;

use cases::fail;

fn exit_code(program: &str, args: &[&str]) -> Option<i32> {
    match Command::new(program).args(args).status() {
        Ok(status) => status.code(),
        Err(err) => fail(format!("could not run {program}: {err}")),
    }
}

fn main() {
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
