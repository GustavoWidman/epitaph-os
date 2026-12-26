//! The part of the NFS client that knows its server, against the one of Linux:
//! after each thing that can happen to a server, a session or a connection,
//! the server has open what the client has open, and nothing else.

use std::time::Duration;

use cases::nfs_mount::{Mount, Wish};
use cases::nfsd::Nfsd;
use nfs::ops::share;

/// Something that happens to a server.
type Mishap = fn(&Nfsd, &mut Mount);

/// Each on its own, with a file that is open for reading and writing by one,
/// one that two have open, and an answer that is under way.
const MISHAPS: [(&str, Mishap); 7] = [
    ("nothing", |_, _| {}),
    ("a cut connection", |_, mount| mount.cut()),
    ("a restart", |server, _| {
        server.stop();
        server.start();
    }),
    ("a restart that nothing comes back from", |server, _| {
        server.stop();
        server.forget();
        server.start();
    }),
    ("the end of the lease", |server, _| server.expire()),
    ("files that are taken away", |server, _| server.revoke()),
    ("files that are taken away twice", |server, mount| {
        server.revoke();
        mount.look();
        mount.agree(server, "the first time");
        server.revoke();
    }),
];

fn one_by_one(server: &Nfsd, minor: u32) {
    for (what, mishap) in MISHAPS {
        let what = format!("version 4.{minor}, {what}");
        println!("{what}");
        let mut mount = Mount::new(minor);
        let reader = mount.open(1, 0, share::READ);
        let writer = mount.open(1, 0, share::WRITE);
        assert_eq!(reader, writer);
        let other = mount.open(2, 0, share::BOTH);
        mount.open(1, 1, share::READ);
        mount.agree(server, &what);
        mount.use_both(writer, other, 0, 30_000);

        let late = Wish::Open {
            owner: 3,
            file: 1,
            access: share::READ,
        };
        mount.begin(late).unwrap();
        mishap(server, &mut mount);
        mount.use_both(other, reader, 0, 60_000);
        while !mount.ends.iter().any(|(wish, _)| *wish == late) {
            mount.step(Duration::from_millis(100));
        }
        mount.agree(server, &what);
        assert_eq!(mount.wanted()[0].access, share::BOTH);

        mount.close(writer, share::WRITE);
        mount.agree(server, &what);
        mount.close(reader, share::READ);
        mount.agree(server, &what);
        mount.leave(server);
    }
}

fn main() {
    let server = Nfsd::new();
    for minor in [2, 1] {
        one_by_one(&server, minor);
    }
    server.end();
}
