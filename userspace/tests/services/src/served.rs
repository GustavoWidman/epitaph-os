//! `served <directory> [kept]`: mounts a filesystem in memory on the directory
//! and serves it until somebody ends it. What programs write to it comes late.
//! With `kept` the manager holds the device for the next start of the service,
//! which keeps the connection when the server is gone.

use std::os::fd::OwnedFd;
use std::os::unix::net::UnixDatagram;

use cases::raw::ENOSYS;
use cases::served::{mount, open_device, Answer, Hook, Server, Setup};
use cases::supervise::pause;
use cases::unix::try_send_files;
use fuse::proto::{flags, Opcode};

fn main() {
    let mut args = std::env::args().skip(1);
    let on = args.next().expect("a directory to mount on");
    let setup = Setup {
        flags: flags::WRITEBACK_CACHE,
        options: "allow_other".into(),
        // A write looks at the mode first, which the server has no part in.
        attr_valid: 600,
        ..Setup::default()
    };
    std::fs::create_dir_all(&on).expect("a directory");
    let device = open_device();
    mount(&device, &on, &setup).expect("a mount");
    if args.next().as_deref() == Some("kept") {
        keep(&device.try_clone().expect("a descriptor").into());
    }
    // Linux looks for the capabilities of a file at each write, until it hears
    // that there are no attributes.
    let plain: Hook = Box::new(|call, _| call.is(Opcode::Getxattr).then_some(Answer::Fail(ENOSYS)));
    let _server = Server::serve(device, &on, setup, plain);
    pause();
}

/// Gives the manager `device` to hold.
fn keep(device: &OwnedFd) {
    let manager = UnixDatagram::unbound().expect("a socket");
    let address = std::env::var_os("NOTIFY_SOCKET").expect("a manager");
    manager.connect(address).expect("the manager");
    try_send_files(&manager.into(), b"FDSTORE=1", &[device]).expect("a notification");
}
