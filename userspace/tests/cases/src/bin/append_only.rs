//! What an append-only file on a tmpfs has does not change.

fn main() {
    cases::append_only::test("/tmp/append_only", true);
}
