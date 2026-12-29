//! `nfs_beside <directory>`: mounts what the machine beside serves on the
//! directory. Once `<directory>.open` is there that machine says nothing more,
//! which `<directory>.silent` tells. On that machine it serves.

use std::fs;
use std::path::Path;
use std::thread;
use std::time::Duration;

use cases::namespaces::must;
use cases::nfs_beside::{serve, serves, try_mount_of, Beside, SERVER};

fn main() {
    if serves() {
        return serve();
    }
    let on = std::env::args().nth(1).expect("a directory to mount on");
    let mut beside = Beside::find();
    must(fs::create_dir_all(&on), &on);
    must(try_mount_of((SERVER, "/"), &on, "vers=4.2", 0), "mount");
    while !Path::new(&format!("{on}.open")).exists() {
        thread::sleep(Duration::from_millis(10));
    }
    // Far longer than the test takes.
    beside.order("silent 600");
    thread::sleep(Duration::from_millis(500));
    must(fs::write(format!("{on}.silent"), ""), "a mark");
}
