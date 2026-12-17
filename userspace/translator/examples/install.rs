//! Install the executable on a test disk from a native process.
use std::{fs::File, os::fd::AsRawFd};

epitaph::native!();

fn main() {
    let file = File::open("/libexec/apps/translator").unwrap();
    epitaph::translation::install(Some(file.as_raw_fd())).unwrap();
}
