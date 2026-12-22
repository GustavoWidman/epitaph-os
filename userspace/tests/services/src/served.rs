//! `served <directory>`: mounts a filesystem in memory on the directory and
//! serves it until somebody ends it. What programs write to it comes late.

use cases::served::{honest, spawn, Setup};
use cases::supervise::pause;
use fuse::proto::flags;

fn main() {
    let on = std::env::args().nth(1).expect("a directory to mount on");
    let setup = Setup {
        flags: flags::WRITEBACK_CACHE,
        options: "allow_other".into(),
        ..Setup::default()
    };
    spawn(&on, setup, |_| {}, honest());
    pause();
}
