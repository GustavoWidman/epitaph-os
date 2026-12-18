//! A Unix socket bound on the ext4 root.

fn main() {
    cases::socket_xattrs::listener("/socket-xattrs");
}
