//! A program on a tmpfs takes no writes while it runs.

fn main() {
    cases::running::test("/tmp/running_program");
}
