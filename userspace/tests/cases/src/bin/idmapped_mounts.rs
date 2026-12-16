// standalone: Executes a copy of itself.
//! ID-mapped mounts of a tmpfs.

use cases::namespaces::{mount, must, umount};

const HERE: &str = "/tmp/idmapped_mounts";

fn main() {
    cases::identity::report_if_asked();
    must(std::fs::create_dir(HERE), "a directory");
    must(mount("tmpfs", HERE, "tmpfs", 0), "a tmpfs");
    cases::idmapped_mounts::check(HERE);
    must(umount(HERE, 0), "umount");
}
