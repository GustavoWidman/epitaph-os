// standalone: Executes a copy of itself.
//! A program on a tmpfs takes no writes while it runs.

fn main() {
    cases::running::test("/tmp/running_program");
}
