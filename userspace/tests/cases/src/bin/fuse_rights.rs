// standalone: Executes a copy of itself.
//! Who may mount a filesystem that a program serves, who may use it, and who
//! decides about its files.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, MetadataExt, PermissionsExt};
use std::sync::atomic::Ordering;

use cases::identity::{self, become_user, become_user_with, expect, install, isolated};
use cases::identity::{GROUP, PR_SET_DUMPABLE, USER};
use cases::mount_fds;
use cases::namespaces::{inside, map_to_root, mounts_of, must, umount, CLONE_NEWUSER, MNT_DETACH};
use cases::net::SOCK_STREAM;
use cases::raw::*;
use cases::served::{honest, mount, open_device, spawn, Answer, Hook, Server, Setup, S_IFREG};
use cases::supervise::{ready, shared, until, POLLIN};
use cases::sys;
use cases::unix::{pair, receive_files, send_files};
use fuse::proto::{flags, Opcode};

const HERE: &str = "/tmp/fuse_rights";
const NOBODY: u32 = 65534;

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

fn setup(options: &str, owner: (u32, u32)) -> Setup {
    Setup {
        options: options.into(),
        owner,
        ..Setup::default()
    }
}

fn stats(path: &str) -> Result<[u64; 4], i32> {
    let (path, mut stats) = (text(path), [0u64; 15]);
    call(Sys::statfs, [at(&path), stats.as_mut_ptr() as u64])?;
    Ok([stats[0], stats[1], stats[2], stats[3]])
}

/// The first words of what `statx` says of the file at `path`, without the
/// attributes, which are about the mount.
fn statx(path: &str, mask: u64) -> Result<Vec<u32>, i32> {
    let (path, mut stat) = (text(path), [0u32; 64]);
    let args = [CWD, at(&path), 0, mask, stat.as_mut_ptr() as u64];
    call(Sys::statx, args)?;
    (stat[2], stat[3]) = (0, 0);
    Ok(stat.to_vec())
}

/// Without `allow_other` only the user who mounted it gets in, whatever
/// others may do.
fn one_user() {
    let server = Server::start(HERE, setup("", (USER, GROUP)), honest());
    server.tree().put("file", S_IFREG | 0o666, b"text");
    let file = server.at("file");
    server.forget_calls();
    expect(
        error(fs::metadata(HERE)),
        Some(EACCES),
        "stat of the mount by root",
    );
    expect(
        error(fs::metadata(&file)),
        Some(EACCES),
        "stat of a file by root",
    );
    expect(error(File::open(&file)), Some(EACCES), "open by root");
    expect(
        stats(HERE).map(|stats| stats[1..].to_vec()),
        Ok(vec![0, 0, 0]),
        "statfs by root",
    );
    expect(
        statx(HERE, 1 << 9),
        Err(EACCES),
        "statx of the size by root",
    );
    let shown = must(statx(HERE, 0), "statx of nothing by root");
    // The mask, the size of a block, the links, the owners and the mode, and
    // then the number, the size and the blocks.
    expect(shown[0] & 0x7ff, 0, "the fields that root sees");
    expect(shown[1..12].to_vec(), vec![0; 11], "what they say");
    let asked = server.count(Opcode::Getattr) + server.count(Opcode::Lookup);
    expect(
        asked + server.count(Opcode::Statfs),
        0,
        "requests on behalf of root",
    );
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(
            fs::read(&file).ok(),
            Some(b"text".to_vec()),
            "a read by the user",
        );
        expect(
            stats(HERE).map(|stats| stats[2]),
            Ok(1 << 20),
            "statfs by the user",
        );
    });
    // An effective id is not enough: the program runs for somebody else.
    isolated(|| {
        let ids = [u64::from(NOBODY), u64::from(USER), u64::from(USER)];
        must(call(Sys::setresgid, [u64::from(GROUP); 3]), "setresgid");
        must(call(Sys::setresuid, ids), "setresuid");
        expect(
            error(File::open(&file)),
            Some(EACCES),
            "open by a set-user-ID program",
        );
    });
    server.end();
}

/// With `default_permissions` the kernel goes by the modes; else it asks the
/// server, which may say something else.
fn who_decides() {
    let options = "allow_other,default_permissions";
    let server = Server::start(HERE, setup(options, (0, 0)), honest());
    server.tree().put("secret", S_IFREG | 0o600, b"text");
    let secret = server.at("secret");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(
            error(File::open(&secret)),
            Some(EACCES),
            "a mode that says no",
        );
        must(fs::metadata(&secret), "stat");
        let refused = fs::set_permissions(&secret, fs::Permissions::from_mode(0o666));
        expect(error(refused), Some(EPERM), "chmod by somebody else");
        expect(
            error(fs::write(server.at("new"), "")),
            Some(EACCES),
            "a file in the root",
        );
    });
    expect(
        server.count(Opcode::Open),
        0,
        "opens that the server hears of",
    );
    expect(server.count(Opcode::Access), 0, "questions of access");
    server.end();

    let server = Server::start(HERE, setup("allow_other", (0, 0)), honest());
    server.tree().put("secret", S_IFREG | 0o600, b"text");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(
            fs::read(&secret).ok(),
            Some(b"text".to_vec()),
            "a server that lets anyone in",
        );
    });
    let caller = server.wait_for(Opcode::Open, 1).header;
    expect((caller.uid, caller.gid), (USER, GROUP), "who asks");
    let deny: Hook = Box::new(|call, _| {
        let is_it = call.is(Opcode::Open) || call.is(Opcode::Access);
        is_it.then_some(match call.header.uid {
            USER => Answer::Fail(EACCES),
            _ => Answer::Ok(Vec::new()),
        })
    });
    server.set_hook(deny);
    let path = text(&secret);
    let access = || call(Sys::faccessat2, [CWD, at(&path), 4, 0x200]);
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(
            error(File::open(&secret)),
            Some(EACCES),
            "a server that refuses",
        );
        expect(access(), Err(EACCES), "faccessat2");
    });
    must(access(), "faccessat2 by root");
    server.set_hook(honest());
    server.forget_calls();
    // The server does not know the request, and hears no more of it.
    must(access(), "faccessat2 without an opinion");
    must(access(), "faccessat2 without an opinion");
    expect(
        server.count(Opcode::Access),
        1,
        "questions that the server does not know",
    );
    server.end();
}

/// A user mounts only in a user namespace of their own, where the server sees
/// ids as they are there.
fn in_a_namespace() {
    isolated(|| {
        become_user(USER, GROUP, &[]);
        let device = open_device();
        let refused = mount(&device, "/tmp", &setup("", (USER, GROUP)));
        expect(refused, Err(EPERM), "a mount by a user");
    });
    must(fs::create_dir_all(HERE), HERE);
    must(chown(HERE, Some(USER), Some(GROUP)), "chown");
    let [ours, theirs] = pair(SOCK_STREAM);
    // Root has no name in the namespace of the user.
    let stranger = sys::spawn(|| {
        until("a file", || ready(theirs.as_raw_fd(), POLLIN) != 0);
        drop(receive_files(&theirs, &mut [0], 64, 0));
        0
    });
    isolated(|| {
        become_user(USER, GROUP, &[]);
        // What /proc has of a process that changed its user is root's.
        must(call(Sys::prctl, [PR_SET_DUMPABLE, 1]), "PR_SET_DUMPABLE");
        inside(CLONE_NEWUSER, || {
            map_to_root(USER, GROUP);
            let server = Server::start(HERE, Setup::default(), honest());
            must(fs::write(server.at("file"), "text"), "a write");
            let caller = server.wait_for(Opcode::Create, 1).header;
            expect((caller.uid, caller.gid), (0, 0), "who made the file");
            let stat = must(fs::metadata(server.at("file")), "stat");
            expect((stat.uid(), stat.gid()), (0, 0), "whose it is");
            let file = must(File::open(server.at("file")), "open").into();
            send_files(&ours, b"x", &[&file]);
            let closes = |uid| {
                let all = server.calls(Opcode::Flush);
                all.into_iter().find(|call| call.header.uid == uid)
            };
            until("a stranger's close", || closes(NOBODY).is_some());
            let who = closes(NOBODY).map(|call| (call.header.gid, call.header.pid));
            expect(who, Some((NOBODY, stranger as u32)), "who closed it");
            drop(file);
            server.tree().at("file").owner = (5, 5);
            let gone = must(fs::metadata(server.at("file")), "stat").uid();
            expect(gone, NOBODY, "an id that is nobody's there");
            let device = open_device();
            let mut wrong = setup("", (5, 0));
            expect(
                mount(&device, "/tmp", &wrong),
                Err(EINVAL),
                "another user's mount",
            );
            wrong.owner = (0, 0);
            must(mount(&device, "/tmp", &wrong), "root's");
            must(umount("/tmp", MNT_DETACH), "umount of what nobody serves");
            // The stranger holds the file until it has read the answer.
            server.end_when_free();
        });
    });
    expect(sys::exit_code(sys::wait(stranger)), Some(0), "the stranger");
    must(chown(HERE, Some(0), Some(0)), "chown");
}

/// The options of a mount stay as they are: `fsconfig` says so, and `mount`
/// goes by the flags alone.
fn options_stay() {
    let server = Server::start(HERE, setup("", (0, 0)), honest());
    let here = text(HERE);
    let picked = must(call(Sys::fspick, [CWD, at(&here), 0]), "fspick");
    for (key, value) in [("allow_other", None), ("source", Some("x"))] {
        expect(mount_fds::set(picked, key, value), Err(EINVAL), key);
    }
    must(mount_fds::set(picked, "ro", None), "ro");
    mount_fds::close(picked);
    let options = text("allow_other");
    let args = [0, at(&here), 0, 32, at(&options)];
    must(call(Sys::mount, args), "a remount");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(error(fs::metadata(HERE)), Some(EACCES), "stat by a user");
    });
    server.end();
}

/// A program's owner lends it their rights, whoever takes them away when the
/// file changes, and not on a mount that says no.
fn set_user_id(flags: u64) {
    let setup = Setup {
        flags: Setup::default().flags | flags,
        ..setup("allow_other,default_permissions", (0, 0))
    };
    let server = Server::start(HERE, setup.clone(), honest());
    let program = server.at("program");
    install(&program, 7, 8, 0o4777);
    let run = || identity::run(&program, || become_user(USER, GROUP, &[]));
    expect(
        run().map(|identity| identity.uids[1]),
        Ok(7),
        "who a set-user-ID program is",
    );
    if flags == 0 {
        isolated(|| {
            become_user_with(USER, GROUP, &[], 0);
            let file = OpenOptions::new().append(true).open(&program);
            must(
                file.and_then(|mut file| std::io::Write::write_all(&mut file, b"x")),
                "a write",
            );
        });
        expect(
            server.tree().at("program").mode & 0o7777,
            0o777,
            "the mode after a write",
        );
        expect(
            run().map(|identity| identity.uids[1]),
            Ok(USER),
            "who it is then",
        );
    }
    server.end();
}

/// What looks at every mount does not wait for a server that is silent.
fn unasked() {
    let asked = shared::<1>();
    let hook: Hook = Box::new(|call, _| {
        let is_start = call.is(Opcode::Init);
        (!is_start).then(|| {
            asked[0].fetch_add(1, Ordering::Relaxed);
            Answer::None
        })
    });
    let server = spawn(HERE, setup("", (USER, GROUP)), |_| (), hook);
    let mounts = mounts_of("self");
    expect(
        mounts.iter().any(|mount| mount.at == HERE),
        true,
        "the mount in the table",
    );
    for file in ["mounts", "mountstats"] {
        must(fs::read_to_string(format!("/proc/self/{file}")), file);
    }
    expect(error(fs::metadata(HERE)), Some(EACCES), "stat by root");
    must(stats(HERE), "statfs by root");
    let here = text(HERE);
    must(
        call(Sys::openat, [CWD, at(&here), 0o10000000]),
        "O_PATH by root",
    );
    expect(asked[0].load(Ordering::Relaxed), 0, "requests that wait");
    must(umount(HERE, 2), "umount");
    cases::supervise::put_down(server);
}

fn main() {
    identity::report_if_asked();
    // Whoever runs the machine lets everyone serve files, as udev does.
    let everyone = fs::Permissions::from_mode(0o666);
    must(fs::set_permissions("/dev/fuse", everyone), "/dev/fuse");
    inside(0, || {
        one_user();
        who_decides();
        in_a_namespace();
        set_user_id(0);
        set_user_id(flags::HANDLE_KILLPRIV);
        set_user_id(flags::HANDLE_KILLPRIV_V2);
        options_stay();
        unasked();
    });
}
