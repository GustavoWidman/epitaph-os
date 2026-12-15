//! Files of `O_TMPFILE` on a tmpfs, and the names `linkat` gives them.

fn main() {
    cases::unnamed_files::check("/tmp");
}
