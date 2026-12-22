//! Names on ext4 and in a tmpfs while a server of files is stopped.

fn main() {
    cases::stopped_server::check(&["", "/tmp"]);
}
