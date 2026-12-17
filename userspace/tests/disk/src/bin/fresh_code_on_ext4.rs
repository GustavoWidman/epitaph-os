//! Code in files on ext4 runs as it was written.

use std::fs::{self, File};

use cases::identity::must;

const PATH: &str = "/fresh_code";

fn main() {
    cases::fresh_code::test(|| {
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(PATH);
        must(fs::remove_file(PATH), "removing the name of the file");
        must(file, "a new file")
    });
}
