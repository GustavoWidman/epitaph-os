//! `sendfile` and `copy_file_range` from a file on ext4 to itself.

fn main() {
    cases::sent_to_itself::check("");
}
