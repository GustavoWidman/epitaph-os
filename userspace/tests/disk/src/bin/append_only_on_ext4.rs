//! What an append-only file on the disk has does not change.

fn main() {
    cases::append_only::test("/append_only", !disk::is_on_cairn());
}
