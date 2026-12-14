//! `std::process::Command`, which starts programs through `posix_spawn`, with
//! stdin, stdout and stderr connected to pipes.

use std::io::Write;
use std::process::{Command, Stdio};

use cases::fail;

fn main() {
    let output = Command::new("/bin/sh")
        .args(["-c", "echo spawn-ok; echo to-stderr >&2; exit 5"])
        .output()
        .unwrap_or_else(|err| fail(format!("could not run /bin/sh: {err}")));
    if output.stdout != b"spawn-ok\n" {
        fail(format!(
            "stdout of sh is {:?}, expected \"spawn-ok\\n\"",
            String::from_utf8_lossy(&output.stdout)
        ));
    }
    if output.stderr != b"to-stderr\n" {
        fail(format!(
            "stderr of sh is {:?}, expected \"to-stderr\\n\"",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    if output.status.code() != Some(5) {
        fail(format!("sh exited with {}, expected 5", output.status));
    }

    // More output than a pipe holds, so the child blocks until it is read.
    let output = Command::new("/bin/seq")
        .args(["1", "20000"])
        .output()
        .unwrap_or_else(|err| fail(format!("could not run /bin/seq: {err}")));
    let expected: String = (1..=20000).map(|i| format!("{i}\n")).collect();
    if output.stdout != expected.as_bytes() {
        fail(format!(
            "seq 1 20000 gave {} bytes that differ from the {} expected",
            output.stdout.len(),
            expected.len()
        ));
    }

    let mut child = Command::new("/bin/tr")
        .args(["a-z", "A-Z"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| fail(format!("could not run /bin/tr: {err}")));
    let mut stdin = child.stdin.take().expect("stdin is piped");
    stdin
        .write_all(b"through tr\n")
        .unwrap_or_else(|err| fail(format!("could not write to tr: {err}")));
    drop(stdin);
    let output = child
        .wait_with_output()
        .unwrap_or_else(|err| fail(format!("could not wait for tr: {err}")));
    if output.stdout != b"THROUGH TR\n" || !output.status.success() {
        fail(format!(
            "tr a-z A-Z gave {:?} and {}",
            String::from_utf8_lossy(&output.stdout),
            output.status
        ));
    }
}
