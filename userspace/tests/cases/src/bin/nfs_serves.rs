//! The NFS server of the kernel, which programs run as they run that of Linux:
//! what a client sees of its files, each operation once, and what comes of
//! clients that ask for more than there is.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::{chown, symlink, FileExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use cases::fail;
use cases::namespaces::{mount, must, umount, MNT_DETACH};
use cases::nfs_ask::{connect, is_ended, Asker};
use cases::nfs_beside::{error, numbers, try_mount_of, AT};
use cases::nfs_use::{as_user, drop_caches, entries, in_pieces, look_at_survey, same};
use cases::nfsd::{said, tell, try_control, Nfsd, FILES, LEASE, NEVER};
use cases::turns::is_epitaph;
use nfs::{
    attr::{Attribute, Bitmap},
    ops::{access, share, Claim, Listing, Open, Operation, Verifier},
    rpc::{Credential, Identity},
    status::Status,
};

const EACCES: i32 = 13;
const EBUSY: i32 = 16;
const EINVAL: i32 = 22;
const EROFS: i32 = 30;
/// Lines of a file that is longer than any single answer.
const LARGE: usize = 400_000;
/// More than one answer to READDIR has.
const MANY: usize = 700;
const USER: u64 = 1000;
/// Seconds after which the server has looked at each connection once more.
const ROUND: u64 = LEASE / 4 + 1;

fn main() {
    let mut server = Nfsd::reading();
    make_files();
    server.export_below("below");
    // It would hold up every thread of Linux's server. Linux does not go on
    // either if it mounts what it serves itself here.
    let deaf = is_epitaph().then(Deaf::new);
    if deaf.is_some() {
        files(1);
        files(2);
    }
    each_operation();
    unknown();
    unanswered();
    too_long();
    if let Some(deaf) = deaf {
        // Linux makes room by ending connections of clients as well.
        too_many();
        deaf.ends();
        // Linux's has more versions, and says some of this in other words.
        run_by_programs(&server);
        waits(&server);
        stopped(&server);
    }
    server.end();
}

fn make_files() {
    let at = |name: &str| format!("{FILES}/{name}");
    must(fs::write(at("large"), numbers(LARGE)), "large");
    must(fs::write(at("small"), "small\n"), "small");
    must(fs::write(at("empty"), ""), "empty");
    must(symlink("small", at("link")), "link");
    must(fs::write(at("secret"), "secret\n"), "secret");
    must(
        fs::set_permissions(at("secret"), Permissions::from_mode(0o600)),
        "chmod",
    );
    must(fs::write(at("own"), "own\n"), "own");
    must(
        chown(at("own"), Some(USER as u32), Some(USER as u32)),
        "chown",
    );
    must(
        fs::set_permissions(at("own"), Permissions::from_mode(0o400)),
        "chmod",
    );
    must(fs::create_dir_all(at("many/deeper")), "many");
    for number in 0..MANY {
        let name = at(&format!("many/a name that is not short {number}"));
        must(fs::write(&name, number.to_string()), &name);
    }
}

/// What a mount shows is what there is.
fn files(minor: u32) {
    must(fs::create_dir_all(AT), AT);
    let options = format!("vers=4.{minor},actimeo=1");
    let source = ("127.0.0.1", "/");
    must(try_mount_of(source, AT, &options, 0), "mount");
    let (here, there) = (Path::new(AT), Path::new(FILES));
    for dir in ["", "many", "many/deeper", "below"] {
        let (here, there) = (here.join(dir), there.join(dir));
        assert_eq!(entries(&here), entries(&there), "{dir}");
        for name in entries(&there) {
            alike(&here.join(&name), &there.join(&name));
        }
    }
    let large = must(File::open(here.join("large")), "large");
    let wanted = numbers(LARGE);
    same("large", &in_pieces(&large, 1 << 20), &wanted);
    let mut end = [0; 100];
    let left = must(large.read_at(&mut end, wanted.len() as u64 - 10), "the end");
    assert_eq!(left, 10);
    assert_eq!(
        must(fs::read_to_string(here.join("link")), "link"),
        "small\n"
    );
    let changes = [
        ("write", error(fs::write(here.join("small"), "other"))),
        ("create", error(fs::write(here.join("new"), "new"))),
        ("mkdir", error(fs::create_dir(here.join("new")))),
        ("unlink", error(fs::remove_file(here.join("small")))),
        (
            "rename",
            error(fs::rename(here.join("small"), here.join("new"))),
        ),
    ];
    // Either the client knows that it has no right to, or the server says so.
    for (what, error) in changes {
        assert!([EACCES, EROFS].contains(&error), "{what}: {error}");
    }
    as_user(USER, USER, || {
        assert_eq!(error(fs::read(here.join("secret"))), EACCES);
        assert_eq!(must(fs::read(here.join("own")), "own"), b"own\n");
    });
    as_user(USER + 1, USER + 1, || {
        assert_eq!(error(fs::read(here.join("own"))), EACCES);
    });
    // A change here gets there.
    must(
        fs::write(there.join("small"), format!("minor {minor}\n")),
        "small",
    );
    thread::sleep(Duration::from_millis(1200));
    drop_caches();
    let small = must(fs::read_to_string(here.join("small")), "small");
    assert_eq!(small, format!("minor {minor}\n"));
    must(fs::write(there.join("small"), "small\n"), "small");
    drop(large);
    must(umount(AT, 0), "umount");
}

fn alike(here: &Path, there: &Path) {
    let look = |path: &Path| {
        let meta = must(fs::symlink_metadata(path), "a file");
        let owner = (meta.uid(), meta.gid());
        let times = (
            meta.mtime(),
            meta.mtime_nsec(),
            meta.ctime(),
            meta.ctime_nsec(),
        );
        // Without the number of the filesystem, which is another one here.
        (
            meta.ino(),
            meta.mode(),
            meta.nlink(),
            owner,
            meta.size(),
            times,
        )
    };
    assert_eq!(look(here), look(there), "{}", there.display());
    if must(fs::symlink_metadata(there), "a file").is_symlink() {
        assert_eq!(
            must(fs::read_link(here), "link"),
            must(fs::read_link(there), "link")
        );
    }
}

/// The operations that the client of this kernel never sends, or not alone.
fn each_operation() {
    const NAME: &[u8] = b"small";
    let mut asker = Asker::new("each");
    let ino = |name: &str| must(fs::metadata(format!("{FILES}/{name}")), name).ino();
    let numbers = Bitmap::of(&[Attribute::FILEID, Attribute::SIZE]);
    let fileid = Bitmap::of(&[Attribute::FILEID]);

    // Down and up again, over the edge of a filesystem.
    let (below, up) = asker.ask(
        |compound| {
            compound.put_root();
            compound.look_up(b"below");
            compound.attributes(fileid);
            compound.look_up_parent();
            compound.attributes(fileid);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            let below = answers.attributes().unwrap().fileid;
            answers.done(Operation::LOOKUPP).unwrap();
            (below, answers.attributes().unwrap().fileid)
        },
    );
    assert_eq!((below, up), (ino("below"), ino("")));
    let top = asker.status(|compound| {
        compound.put_root();
        compound.look_up_parent();
    });
    assert_eq!(top, Status::NOENT, "above the root");

    let small = asker.ask(
        |compound| {
            compound.put_root();
            compound.look_up(NAME);
            compound.handle();
            compound.access(access::READ | access::MODIFY | access::EXECUTE);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::LOOKUP).unwrap();
            let handle = answers.handle().unwrap();
            assert_eq!(answers.access().unwrap().granted, access::READ);
            handle
        },
    );
    let missing = asker.status(|compound| {
        compound.put_root();
        compound.look_up(b"missing");
    });
    assert_eq!(missing, Status::NOENT);

    // SAVEFH, RESTOREFH, and READ without a state.
    let read = asker.ask(
        |compound| {
            compound.put(&small);
            compound.save();
            compound.put_root();
            compound.restore();
            compound.read(nfs::handle::StateId::ANONYMOUS, 1, 100);
        },
        |mut answers| {
            answers.done(Operation::PUTFH).unwrap();
            answers.done(Operation::SAVEFH).unwrap();
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.done(Operation::RESTOREFH).unwrap();
            let data = answers.data(100).unwrap();
            assert!(data.is_end);
            data.bytes.to_vec().unwrap()
        },
    );
    assert_eq!(read, b"mall\n");

    // A state from its start to its end.
    let open = Open {
        access: share::READ,
        owner: b"owner",
        making: None,
        claim: Claim::Name(NAME),
    };
    let state = asker.ask(
        |compound| {
            compound.put_root();
            compound.open(&open);
        },
        |mut answers| {
            answers.done(Operation::PUTROOTFH).unwrap();
            answers.open().unwrap().state
        },
    );
    let tested = asker.ask(
        |compound| compound.test_states(&[state]),
        |mut answers| answers.test_states(1).unwrap().collect::<Vec<_>>(),
    );
    assert_eq!(tested, [Status::OK]);
    assert_eq!(
        asker.status(|compound| compound.free_state(state)),
        Status::LOCKS_HELD
    );
    let shown = clients_said("states");
    let wanted = "filename: \"/small\", owner: \"owner\" }";
    assert!(shown.contains(wanted), "{shown}");
    let closed = asker.status(|compound| {
        compound.put(&small);
        compound.read(state, 0, 10);
        compound.close(state);
    });
    assert_eq!(closed, Status::OK);
    let to_write = asker.status(|compound| {
        compound.put_root();
        compound.open(&Open {
            access: share::WRITE,
            ..open
        });
    });
    assert_eq!(to_write, Status::ROFS);

    // With one entry at a time a listing is no other.
    let mut names = listed(&mut asker, 512, numbers);
    names.sort();
    assert_eq!(names, entries(Path::new(FILES)));

    by_hand(&mut asker);
    let session = asker.session;
    let left = asker.alone(
        |compound| compound.destroy_session(&session),
        |answers| answers.status(),
    );
    assert_eq!(left.unwrap(), Status::OK);
    let client = asker.client;
    let left = asker.alone(
        |compound| compound.destroy_client(client),
        |answers| answers.status(),
    );
    assert_eq!(left.unwrap(), Status::OK);
}

fn listed(asker: &mut Asker, most: u32, attributes: Bitmap) -> Vec<String> {
    let mut names = Vec::new();
    let (mut cookie, mut verifier) = (0, Verifier::default());
    loop {
        let listing = Listing {
            cookie,
            verifier,
            names: most,
            most,
            attributes,
        };
        let is_end = asker.ask(
            |compound| {
                compound.put_root();
                compound.list(&listing);
            },
            |mut answers| {
                answers.done(Operation::PUTROOTFH).unwrap();
                let mut entries = answers.list().unwrap();
                verifier = entries.verifier;
                while let Some(entry) = entries.read().unwrap() {
                    cookie = entry.cookie;
                    let name = entry.name.to_vec().unwrap();
                    names.push(String::from_utf8(name).unwrap());
                }
                entries.is_end()
            },
        );
        if is_end {
            return names;
        }
    }
}

/// Those that the client of this kernel does not know how to write.
fn by_hand(asker: &mut Asker) {
    const PUTROOTFH: u32 = Operation::PUTROOTFH.0;
    let status = asker.status_of(2, |writer| {
        writer.u32(PUTROOTFH);
        writer.u32(Operation::SECINFO.0);
        writer.opaque(b"small");
    });
    assert_eq!(status, Status::OK, "SECINFO");
    let status = asker.status_of(2, |writer| {
        writer.u32(PUTROOTFH);
        writer.u32(Operation::SECINFO_NO_NAME.0);
        writer.u32(0);
    });
    assert_eq!(status, Status::OK, "SECINFO_NO_NAME");
    assert_eq!(
        asker.status_of(1, |writer| writer.u32(Operation::PUTPUBFH.0)),
        Status::OK,
        "PUTPUBFH"
    );
    // Whether the root is a directory.
    for (operation, wanted) in [
        (Operation::VERIFY, Status::OK),
        (Operation::NVERIFY, Status::SAME),
    ] {
        let status = asker.status_of(2, |writer| {
            writer.u32(PUTROOTFH);
            writer.u32(operation.0);
            Bitmap::of(&[Attribute::TYPE]).write(writer);
            writer.opaque(&2_u32.to_be_bytes());
        });
        assert_eq!(status, wanted, "{operation:?}");
    }
}

fn clients_said(what: &str) -> String {
    let dir = "/tmp/nfsd/control/clients";
    // One that is about to leave may be gone by then.
    let texts = entries(Path::new(dir))
        .into_iter()
        .filter_map(|client| fs::read_to_string(format!("{dir}/{client}/{what}")).ok());
    texts.collect()
}

/// Who has no exports is told no more than that.
fn unknown() {
    const FROM: [u8; 4] = [127, 0, 0, 2];
    tell("auth.unix.ip", &format!("nfsd 127.0.0.2 {NEVER}"));
    let refused = Asker::stranger(FROM, "unknown").introduce();
    assert!(refused.is_err(), "{refused:?}");
    // It may ask whether there is a server.
    let content = "/proc/net/rpc/auth.unix.ip/content";
    let text = must(fs::read_to_string(content), content);
    assert!(text.contains("127.0.0.1 test"), "{text}");
    let nobody = Credential::Sys(Identity {
        stamp: 1,
        machine: b"asker",
        uid: USER as u32,
        gid: USER as u32,
        groups: &[],
    });
    let mut asker = Asker::new("nobody");
    let status = asker.ask_as(
        nobody,
        |compound| {
            compound.put_root();
            compound.look_up(b"secret");
            compound.read(nfs::handle::StateId::ANONYMOUS, 0, 10);
        },
        |answers| answers.status(),
    );
    assert_eq!(status, Status::ACCESS);
}

/// A request that needs to know of an export waits for a second, and then the
/// client is to ask again. It finds the answer that came in the meantime.
fn unanswered() {
    let dir = format!("{FILES}/new");
    must(fs::create_dir(&dir), "mkdir");
    must(mount("tmpfs", &dir, "tmpfs", 0), "mount");
    let path = "/proc/net/rpc/nfsd.export/channel";
    let mut channel = must(OpenOptions::new().read(true).write(true).open(path), path);
    // Whoever only opened it does not answer yet.
    assert_eq!(must(channel.read(&mut [0; 4096]), "no question"), 0);
    let mut asker = Asker::new("early");
    let look = |asker: &mut Asker| {
        asker.status(|compound| {
            compound.put_root();
            compound.look_up(b"new");
        })
    };
    let start = Instant::now();
    assert_eq!(look(&mut asker), Status::DELAY);
    let waited = start.elapsed();
    assert!(waited >= Duration::from_millis(900), "{waited:?}");
    let mut line = [0; 4096];
    let len = must(channel.read(&mut line), "a question");
    assert_eq!(
        String::from_utf8_lossy(&line[..len]),
        format!("test {dir}\n")
    );
    // It is asked once, however often the client comes.
    assert_eq!(look(&mut asker), Status::DELAY);
    assert_eq!(must(channel.read(&mut line), "no question"), 0);
    must(
        channel.write_all(format!("test {dir} {NEVER}\n").as_bytes()),
        "answer",
    );
    assert_eq!(look(&mut asker), Status::OK);
    drop(channel);
    // Linux remembers with the answer what was asked for.
    must(umount(&dir, MNT_DETACH), "umount");
    must(fs::remove_dir(&dir), "rmdir");
}

/// A request that is longer than the server takes ends the connection when its
/// length is there.
fn too_long() {
    let mut stream = connect([127, 0, 0, 1]);
    let length = 0x8000_0000_u32 | 64 << 20;
    must(stream.write_all(&length.to_be_bytes()), "a length");
    assert!(is_ended(&stream));
}

/// Connections of which nothing comes leave room for those with a client.
fn too_many() {
    const CONNECTIONS: usize = 100;
    let mut asker = Asker::new("first");
    let silent: Vec<TcpStream> = (0..CONNECTIONS).map(|_| connect([127, 0, 0, 1])).collect();
    let mut late = Asker::new("late");
    for asker in [&mut asker, &mut late] {
        assert_eq!(asker.status(|compound| compound.put_root()), Status::OK);
    }
    let has_ended = |stream: &&TcpStream| {
        must(stream.set_nonblocking(true), "O_NONBLOCK");
        match (&mut &**stream).read(&mut [0; 1]) {
            Err(err) => err.kind() != ErrorKind::WouldBlock,
            Ok(len) => len == 0,
        }
    };
    let ended = silent.iter().filter(has_ended).count();
    assert!(
        ended >= CONNECTIONS - 64,
        "{ended} of {CONNECTIONS} have ended"
    );
}

/// A client that asks for much and takes none of it.
struct Deaf {
    asker: Asker,
    since: Instant,
}

impl Deaf {
    fn new() -> Deaf {
        let mut asker = Asker::new("deaf");
        let small = asker.ask(
            |compound| {
                compound.put_root();
                compound.look_up(b"large");
                compound.handle();
            },
            |mut answers| {
                answers.done(Operation::PUTROOTFH).unwrap();
                answers.done(Operation::LOOKUP).unwrap();
                answers.handle().unwrap()
            },
        );
        for slot in 1..32 {
            let sent = asker.send(slot, |compound| {
                compound.put(&small);
                compound.read(nfs::handle::StateId::ANONYMOUS, 0, 1 << 20);
            });
            must(sent, "a request");
        }
        Deaf {
            asker,
            since: Instant::now(),
        }
    }

    /// Its connection does not last longer than its lease. It hears of that when
    /// it goes on, and what had arrived by then may come first.
    fn ends(self) {
        let port = must(self.asker.stream.local_addr(), "an address").port();
        let over = self.since + Duration::from_secs(LEASE + ROUND + 5);
        while is_connected(port) {
            assert!(Instant::now() < over, "the server keeps the connection");
            thread::sleep(Duration::from_millis(100));
        }
        let mut stream = &self.asker.stream;
        let mut piece = vec![0; 1 << 16];
        let mut taken = 0;
        loop {
            match stream.read(&mut piece) {
                Ok(0) => return,
                Ok(len) => taken += len,
                Err(err) if err.kind() == ErrorKind::ConnectionReset => return,
                Err(err) => fail(format!("the connection is still there: {err}")),
            }
            assert!(taken < 31 << 20, "all of the answers");
        }
    }
}

/// Whether the server has a connection from this port.
fn is_connected(port: u16) -> bool {
    let table = "/proc/self/net/tcp";
    let ends = format!(":0801 0100007F:{port:04X} ");
    must(fs::read_to_string(table), table).contains(&ends)
}

/// The files that programs run the server by.
fn run_by_programs(server: &Nfsd) {
    let refusal = |name: &str, line: &str| error(try_control(name, line));
    assert_eq!(said("threads"), "8\n");
    assert_eq!(said("portlist"), "tcp 2049\ntcp 2049\n");
    assert_eq!(said("versions"), "+4 -4.0 +4.1 +4.2\n");
    assert_eq!(said("nfsv4leasetime"), format!("{LEASE}\n"));
    for name in ["versions", "nfsv4leasetime", "portlist"] {
        let line = if name == "portlist" { "tcp 2050" } else { "20" };
        assert_eq!(refusal(name, line), EBUSY, "{name}");
    }
    assert_eq!(refusal("threads", "-1"), EINVAL);
    for count in ["2", "4"] {
        must(try_control("threads", count), "threads");
        assert_eq!(said("threads"), format!("{count}\n"));
    }
    assert!(said("exports").contains(FILES), "{}", said("exports"));

    let mut asker = Asker::new("forgotten");
    let info = clients_said("info");
    assert!(info.contains("name: \"forgotten\""), "{info}");
    assert!(info.contains("address: \"127.0.0.1\""), "{info}");
    server.expire();
    assert_eq!(server.clients(), 0);
    let status = asker.alone(
        // A number that no client has.
        |compound| compound.destroy_client(u64::MAX),
        |answers| answers.status(),
    );
    assert_eq!(status.unwrap(), Status::STALE_CLIENTID);

    look_at_survey(|survey| {
        assert!(survey.contains("the NFS server serves clients"), "{survey}");
    });
}

/// After a restart a server waits for the clients of before, until somebody
/// tells it not to.
fn waits(server: &Nfsd) {
    assert_eq!(said("v4_end_grace"), "Y\n");
    server.stop();
    assert_eq!(said("v4_end_grace"), "N\n");
    server.await_another();
    server.start();
    let mut asker = Asker::new("new");
    let open = Open {
        access: share::READ,
        owner: b"owner",
        making: None,
        claim: Claim::Name(b"small"),
    };
    let mut opens = || {
        asker.status(|compound| {
            compound.put_root();
            compound.open(&open);
        })
    };
    assert_eq!(opens(), Status::GRACE);
    assert_eq!(said("v4_end_grace"), "N\n");
    must(try_control("v4_end_grace", "Y"), "v4_end_grace");
    let end = Instant::now() + Duration::from_secs(5);
    while said("v4_end_grace") != "Y\n" {
        assert!(Instant::now() < end, "it still waits");
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(opens(), Status::OK);
}

/// A server that ends takes its connections along, and lets go of the files.
fn stopped(server: &Nfsd) {
    let asker = Asker::new("last");
    server.stop();
    assert!(is_ended(&asker.stream));
    assert_eq!(said("threads"), "0\n");
    assert_eq!(said("portlist"), "");
    assert_eq!(
        TcpStream::connect("127.0.0.1:2049")
            .map(drop)
            .map_err(|err| err.kind()),
        Err(ErrorKind::ConnectionRefused)
    );
    // Nothing of it is in use any more.
    must(umount(&format!("{FILES}/below"), 0), "umount");
    must(try_control("versions", "+3 -4.2 +4.1"), "versions");
    assert_eq!(said("versions"), "+4 -4.0 +4.1 -4.2\n");
    must(try_control("versions", "-4.1"), "versions");
    assert_eq!(said("versions"), "-4 -4.0 -4.1 -4.2\n");
    assert!(try_control("threads", "1").is_err());
}
