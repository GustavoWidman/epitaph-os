//! Executable mappings, protected writes and concurrent code replacement.
use cases::translator::{installed, run, FOREIGN, NATIVE};
use std::process::Command;
epitaph::native!();

fn main() {
    installed(|| {
        for arch in [NATIVE, FOREIGN] {
            run(&format!("/bin/alias-{arch}"), &[]);
            run(&format!("/bin/trampoline-{arch}"), &[]);
            run(&format!("/bin/stack-{arch}"), &["protect"]);
        }
        run(&format!("/bin/code-{NATIVE}"), &[]);
        let output = Command::new(format!("/bin/code-{FOREIGN}"))
            .env("EPITAPH_TRANSLATE_LOG", "1")
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{} {log}", output.status);
        // during_read holds a page for 20 ms. Allow timeout retries,
        // unrelated syscall completions and slow virtual CPUs.
        let waits = log.matches("waiting for syscall output").count();
        assert!((1..100).contains(&waits), "{waits} waits: {log}");
    });
}
