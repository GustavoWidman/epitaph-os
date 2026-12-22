//! `sendfile` and `copy_file_range` from a file on a tmpfs to itself.

fn main() {
    cases::sent_to_itself::check("/tmp");
}
