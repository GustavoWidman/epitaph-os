//! Executable mappings, protected writes and concurrent code replacement.
use cases::translator::{installed, run, FOREIGN, NATIVE};
epitaph::native!();

fn main() {
    installed(|| {
        for arch in [NATIVE, FOREIGN] {
            run(&format!("/bin/code-{arch}"), &[]);
        }
    });
}
