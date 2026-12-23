//! Holes and whiteouts on ext4.

fn main() {
    cases::holes_and_whiteouts::check("", !disk::is_on_cairn());
}
