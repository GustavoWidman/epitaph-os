// standalone: Executes a copy of itself.
//! Overlays of directories of a tmpfs.

fn main() {
    cases::overlays::check("/tmp");
}
