//! Exercise pthread TLS, stack reuse, fork while workers run and vfork/exec.
use cases::translator::{installed, run, FOREIGN, NATIVE};
epitaph::native!();

fn main() {
    installed(|| {
        for arch in [NATIVE, FOREIGN] {
            run(&format!("/bin/threads-{arch}"), &[]);
        }
    });
}
