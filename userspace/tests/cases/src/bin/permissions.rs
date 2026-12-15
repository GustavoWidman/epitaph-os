//! What a user without privileges may not do, and which capability each
//! of those things takes. Every action runs three times: by a user with no
//! capability, by one with every capability but the ones that allow it,
//! and by one with nothing else.

use std::ffi::c_int;
use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::{chown, symlink, MetadataExt, PermissionsExt};

use cases::identity::*;
use cases::raw::{at, call, text, Sys, CWD, EACCES, EINVAL, ENODATA, EPERM, KEEP};
use cases::{fail, sys};

const DIR: &str = "/tmp/permissions";
const USER: u32 = 1000;
const GROUP: u32 = 100;
const OTHER_GROUP: u32 = 50;

const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_NOATIME: u64 = 0o1000000;
const AT_EACCESS: u64 = 0x200;

extern "C" {
    fn umask(mask: u32) -> u32;
    fn setpgid(pid: c_int, pgid: c_int) -> c_int;
}

type Done = Result<u64, i32>;

fn path(name: &str) -> String {
    format!("{DIR}/{name}")
}

/// A path argument of a call made by name.
fn named(name: &str) -> std::ffi::CString {
    text(&path(name))
}

fn open(name: &str, flags: u64) -> Done {
    let fd = call(Sys::openat, [CWD, at(&named(name)), flags, 0o644])?;
    // SAFETY: the descriptor was just opened here.
    unsafe { sys::close(fd as c_int) };
    Ok(0)
}

fn done<T>(result: std::io::Result<T>) -> Done {
    match result {
        Ok(_) => Ok(0),
        Err(err) => Err(err.raw_os_error().unwrap_or(0)),
    }
}

fn chmod(name: &str, mode: u32) -> Done {
    call(Sys::fchmodat, [CWD, at(&named(name)), mode.into()])
}

fn own(name: &str, uid: u32, gid: u32) -> Done {
    let name = named(name);
    call(Sys::fchownat, [CWD, at(&name), uid.into(), gid.into(), 0])
}

fn rename(from: &str, to: &str) -> Done {
    let (from, to) = (named(from), named(to));
    call(Sys::renameat2, [CWD, at(&from), CWD, at(&to), 0])
}

fn touch(name: &str, times: Option<&[i64; 4]>) -> Done {
    let times = times.map_or(0, |times| times.as_ptr() as u64);
    call(Sys::utimensat, [CWD, at(&named(name)), times, 0])
}

fn set_xattr(name: &str, attribute: &str, value: &[u8]) -> Done {
    let (file, attribute) = (named(name), text(attribute));
    let value = (value.as_ptr() as u64, value.len() as u64);
    let args = [at(&file), at(&attribute), value.0, value.1, 0];
    call(Sys::setxattr, args)
}

fn mode_of(name: &str) -> u32 {
    fs::metadata(path(name)).map_or(0, |meta| meta.mode() & 0o7777)
}

/// Makes the files the actions work on, as root.
fn set_up() {
    let _ = fs::remove_dir_all(DIR);
    let file = |name: &str, uid: u32, gid: u32, mode: u32| {
        let name = path(name);
        let made = fs::write(&name, b"content")
            .and_then(|()| chown(&name, Some(uid), Some(gid)))
            .and_then(|()| fs::set_permissions(&name, fs::Permissions::from_mode(mode)));
        must(done(made), &name);
    };
    let dir = |name: &str, mode: u32| {
        let name = path(name);
        let made = fs::create_dir(&name)
            .and_then(|()| fs::set_permissions(&name, fs::Permissions::from_mode(mode)));
        must(done(made), &name);
    };
    dir("", 0o755);
    dir("closed", 0o700);
    dir("unlisted", 0o711);
    dir("unsearched", 0o744);
    dir("readable", 0o755);
    dir("shared", 0o777);
    dir("sticky", 0o1777);
    file("closed/file", 0, 0, 0o666);
    file("unlisted/file", 0, 0, 0o644);
    file("unsearched/file", 0, 0, 0o644);
    file("readable/file", 0, 0, 0o644);
    file("sticky/root", 0, 0, 0o666);
    file("sticky/user", USER, GROUP, 0o666);
    file("secret", 0, 0, 0o600);
    file("group", 0, OTHER_GROUP, 0o640);
    file("public", 0, 0, 0o644);
    file("world", 0, 0, 0o666);
    file("mine", USER, GROUP, 0o600);
}

/// Something only the owner of one of `capabilities` may do, and the
/// error everyone else gets.
struct Privileged<'a> {
    what: &'static str,
    capabilities: &'a [u32],
    error: i32,
    action: &'a dyn Fn() -> Done,
}

/// The fields of a [`Privileged`], in order.
type Case<'a> = (&'static str, &'a [u32], i32, &'a dyn Fn() -> Done);

fn files() {
    const READ: &[u32] = &[CAP_DAC_READ_SEARCH, CAP_DAC_OVERRIDE];
    const WRITE: &[u32] = &[CAP_DAC_OVERRIDE];
    const OWNER: &[u32] = &[CAP_FOWNER];
    let remove = |name: &str, flags: u64| call(Sys::unlinkat, [CWD, at(&named(name)), flags]);
    let then = [1i64, 0, 1, 0];
    let mut capability = [0u8; 20];
    capability[..4].copy_from_slice(&0x0200_0000u32.to_le_bytes());
    let cases: &[Case] = &[
        ("reading a file", READ, EACCES, &|| open("secret", 0)),
        ("reading through a closed directory", READ, EACCES, &|| {
            open("closed/file", 0)
        }),
        (
            "walking a directory without search permission",
            READ,
            EACCES,
            &|| open("unsearched/file", 0),
        ),
        ("naming a file in a closed directory", READ, EACCES, &|| {
            done(fs::metadata(path("closed/file")))
        }),
        ("listing a directory", READ, EACCES, &|| open("unlisted", 0)),
        ("writing a file", WRITE, EACCES, &|| {
            open("public", O_WRONLY)
        }),
        ("truncating while opening", WRITE, EACCES, &|| {
            open("public", O_TRUNC)
        }),
        ("truncating by name", WRITE, EACCES, &|| {
            call(Sys::truncate, [at(&named("public")), 0])
        }),
        ("creating a file", WRITE, EACCES, &|| {
            open("readable/new", O_WRONLY | O_CREAT)
        }),
        ("making a directory", WRITE, EACCES, &|| {
            call(Sys::mkdirat, [CWD, at(&named("readable/dir")), 0o755])
        }),
        ("making a link", WRITE, EACCES, &|| {
            done(symlink("target", path("readable/link")))
        }),
        ("removing a file", WRITE, EACCES, &|| {
            remove("readable/file", 0)
        }),
        ("renaming a file away", WRITE, EACCES, &|| {
            rename("readable/file", "shared/file")
        }),
        ("renaming a file in", WRITE, EACCES, &|| {
            rename("mine", "readable/mine")
        }),
        ("removing from a sticky directory", OWNER, EPERM, &|| {
            remove("sticky/root", 0)
        }),
        ("renaming in a sticky directory", OWNER, EPERM, &|| {
            rename("sticky/root", "sticky/moved")
        }),
        ("replacing in a sticky directory", OWNER, EPERM, &|| {
            rename("sticky/user", "sticky/root")
        }),
        ("changing permissions", OWNER, EPERM, &|| {
            chmod("public", 0o600)
        }),
        ("setting a time", OWNER, EPERM, &|| {
            touch("world", Some(&then))
        }),
        (
            "touching a file",
            &[CAP_FOWNER, CAP_DAC_OVERRIDE],
            EACCES,
            &|| touch("public", None),
        ),
        ("reading without a trace", OWNER, EPERM, &|| {
            open("public", O_NOATIME)
        }),
        ("giving a file away", &[CAP_CHOWN], EPERM, &|| {
            own("mine", 0, KEEP)
        }),
        (
            "giving a file to another group",
            &[CAP_CHOWN],
            EPERM,
            &|| own("mine", KEEP, 7),
        ),
        ("taking a file", &[CAP_CHOWN], EPERM, &|| {
            own("world", USER, KEEP)
        }),
        ("making a device", &[CAP_MKNOD], EPERM, &|| {
            let name = named("shared/device");
            call(Sys::mknodat, [CWD, at(&name), 0o020666, 0x103])
        }),
        ("an attribute of a file", WRITE, EACCES, &|| {
            set_xattr("public", "user.note", b"note")
        }),
        ("a trusted attribute", &[CAP_SYS_ADMIN], EPERM, &|| {
            set_xattr("mine", "trusted.note", b"note")
        }),
        ("file capabilities", &[CAP_SETFCAP], EPERM, &|| {
            set_xattr("mine", "security.capability", &capability)
        }),
    ];
    for &(what, capabilities, error, action) in cases {
        check(Privileged {
            what,
            capabilities,
            error,
            action,
        });
    }
}

fn system() {
    // SAFETY: plain call.
    let root = unsafe { sys::getpid() } as u64;
    let of_root = |entry: &str| format!("/proc/{root}/{entry}");
    let host = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let host = host.trim_end();
    let (target, kind) = (named("shared"), text("tmpfs"));
    let limit = |pid: u64, limit: Option<[u64; 2]>| {
        let mut old = [0u64; 2];
        let new = limit.map_or(0, |limit| Box::leak(Box::new(limit)).as_ptr() as u64);
        call(Sys::prlimit64, [pid, 4, new, old.as_mut_ptr() as u64])
    };
    let buffer = |name: u64| {
        let socket = call(Sys::socket, [1, 1, 0])? as c_int;
        let size: c_int = 4096;
        // SAFETY: the option is an int, and the descriptor is the socket's.
        let set = unsafe {
            cases::net::raw::setsockopt(socket, 1, name as c_int, (&raw const size).cast(), 4)
        };
        match set {
            0 => Ok(0),
            _ => Err(sys::errno()),
        }
    };
    let name = |sys: Sys, name: &str| call(sys, [name.as_ptr() as u64, name.len() as u64]);
    const ADMIN: &[u32] = &[CAP_SYS_ADMIN];
    const PTRACE: &[u32] = &[CAP_SYS_PTRACE];
    let cases: &[Case] = &[
        ("mount", ADMIN, EPERM, &|| {
            let args = [at(&kind), at(&target), at(&kind), 0, 0];
            call(Sys::mount, args)?;
            call(Sys::umount2, [at(&target), 0])
        }),
        ("umount", ADMIN, EPERM, &|| {
            // Nothing is mounted there, which only who may unmount learns.
            match call(Sys::umount2, [at(&target), 0]) {
                Err(EINVAL) => Ok(0),
                done => done,
            }
        }),
        ("sethostname", ADMIN, EPERM, &|| {
            name(Sys::sethostname, host)
        }),
        ("setdomainname", ADMIN, EPERM, &|| {
            name(Sys::setdomainname, "(none)")
        }),
        ("chroot", &[CAP_SYS_CHROOT], EPERM, &|| {
            call(Sys::chroot, [at(&text("/"))])
        }),
        // Only whether Ctrl-Alt-Del restarts the machine.
        ("reboot", &[CAP_SYS_BOOT], EPERM, &|| {
            call(Sys::reboot, [0xfee1_dead, 672_274_793, 0, 0])
        }),
        ("a raw socket", &[CAP_NET_RAW], EPERM, &|| {
            call(Sys::socket, [2, 3, 1])
        }),
        (
            "a port of the system",
            &[CAP_NET_BIND_SERVICE],
            EACCES,
            &|| done(TcpListener::bind("127.0.0.1:1023")),
        ),
        (
            "a send buffer past the limit",
            &[CAP_NET_ADMIN],
            EPERM,
            &|| buffer(32),
        ),
        (
            "a receive buffer past the limit",
            &[CAP_NET_ADMIN],
            EPERM,
            &|| buffer(33),
        ),
        ("signalling root", &[CAP_KILL], EPERM, &|| {
            call(Sys::kill, [root, 0])
        }),
        ("signalling a thread of root", &[CAP_KILL], EPERM, &|| {
            call(Sys::tgkill, [root, root, 0])
        }),
        ("signalling a group of root", &[CAP_KILL], EPERM, &|| {
            // The caller is in the group too, and may always signal itself.
            // SAFETY: moves this process alone to a group of its own.
            unsafe { setpgid(0, 0) };
            call(Sys::kill, [(root as i64).wrapping_neg() as u64, 0])
        }),
        (
            "reading the limits of root",
            &[CAP_SYS_RESOURCE],
            EPERM,
            &|| limit(root, None),
        ),
        ("raising a limit", &[CAP_SYS_RESOURCE], EPERM, &|| {
            limit(0, Some([0, 1 << 20]))?;
            limit(0, Some([0, 1 << 21]))
        }),
        ("a large pipe", &[CAP_SYS_RESOURCE], EPERM, &|| {
            const F_SETPIPE_SZ: u64 = 1031;
            let (read, _write) = sys::pipe_pair();
            call(Sys::fcntl, [read as u64, F_SETPIPE_SZ, 2 << 20])
        }),
        ("moving root's threads", &[CAP_SYS_NICE], EPERM, &|| {
            let all = [u64::MAX];
            call(Sys::sched_setaffinity, [root, 8, all.as_ptr() as u64])
        }),
        (
            "root's memory map",
            &[CAP_SYS_PTRACE, CAP_PERFMON, CAP_SYS_ADMIN],
            EACCES,
            &|| done(fs::File::open(of_root("maps"))),
        ),
        ("root's program", PTRACE, EACCES, &|| {
            done(fs::read_link(of_root("exe")))
        }),
        ("root's working directory", PTRACE, EACCES, &|| {
            done(fs::read_link(of_root("cwd")))
        }),
        (
            "root's descriptors",
            &[CAP_DAC_OVERRIDE, CAP_DAC_READ_SEARCH],
            EACCES,
            &|| done(fs::read_dir(of_root("fd"))),
        ),
        ("becoming root", &[CAP_SETUID], EPERM, &|| {
            call(Sys::setresuid, [0, 0, 0])
        }),
        ("becoming root's group", &[CAP_SETGID], EPERM, &|| {
            call(Sys::setresgid, [0, 0, 0])
        }),
        ("joining groups", &[CAP_SETGID], EPERM, &|| {
            call(Sys::setgroups, [0, 0])
        }),
        (
            "dropping from the bounding set",
            &[CAP_SETPCAP],
            EPERM,
            &|| call(Sys::prctl, [24, 0]),
        ),
    ];
    for &(what, capabilities, error, action) in cases {
        check(Privileged {
            what,
            capabilities,
            error,
            action,
        });
    }
}

fn check(case: Privileged) {
    let allowed: u64 = case.capabilities.iter().map(|&one| cap(one)).sum();
    let run = |who: &str, kept: u64, want: Option<i32>| {
        isolated(|| {
            become_user_with(USER, GROUP, &[GROUP], kept);
            let got = (case.action)().err();
            if got != want {
                fail(format!("{} {who}: error {got:?}, want {want:?}", case.what));
            }
        });
    };
    run("by a user", 0, Some(case.error));
    let others = all_caps() & !allowed;
    run("without the capability", others, Some(case.error));
    for &one in case.capabilities {
        set_up();
        run("with the capability", cap(one), None);
    }
    set_up();
}

/// What the same user may do, so that refusing everything does not pass.
fn allowed() {
    isolated(|| {
        become_user(USER, GROUP, &[GROUP, OTHER_GROUP]);
        must(open("group", 0), "reading with the group's permission");
        expect(
            open("group", O_RDWR),
            Err(EACCES),
            "writing with the group's read permission",
        );
        must(open("world", O_RDWR), "writing a file open to all");
        must(open("unlisted/file", 0), "a name in an unlisted directory");
        must(open("shared/new", O_WRONLY | O_CREAT), "creating a file");
        let made = fs::metadata(path("shared/new")).map(|meta| (meta.uid(), meta.gid()));
        expect(made.ok(), Some((USER, GROUP)), "the owner of a new file");
        must(touch("world", None), "touching a file open to all");
        must(rename("shared/new", "sticky/new"), "renaming");
        let fifo = named("shared/fifo");
        must(
            call(Sys::mknodat, [CWD, at(&fifo), 0o010644, 0]),
            "making a FIFO",
        );
        must(set_xattr("mine", "user.note", b"note"), "an attribute");
        must(
            done(fs::remove_file(path("sticky/user"))),
            "removing an own file from a sticky directory",
        );
        // A name in the trusted namespace is not even shown to exist.
        let (file, attribute) = (named("mine"), text("trusted.note"));
        let got = call(Sys::getxattr, [at(&file), at(&attribute), 0, 0]);
        expect(got, Err(ENODATA), "a trusted attribute");

        // A change of group keeps to the user's groups, and takes the
        // set-ID bits.
        must(chmod("mine", 0o6755), "chmod");
        expect(mode_of("mine"), 0o6755, "the set-ID bits");
        must(own("mine", KEEP, OTHER_GROUP), "chown to an own group");
        expect(mode_of("mine"), 0o755, "the bits after chown");
        must(chmod("mine", 0o4755), "chmod");
        must(done(fs::write(path("mine"), b"new")), "a write");
        expect(mode_of("mine"), 0o755, "the bits after a write");

        let child = sys::spawn(|| loop {
            // SAFETY: waiting for the signal that ends this process.
            unsafe { sys::pause() };
        });
        must(call(Sys::kill, [child as u64, 15]), "signalling a child");
        expect(sys::term_signal(sys::wait(child)), Some(15), "the child");
        must(call(Sys::kill, [u64::MAX, 0]), "kill(-1, 0)");
    });
    isolated(|| {
        become_user(USER, GROUP, &[]);
        must(chmod("mine", 0o755), "chmod");
        must(own("mine", KEEP, GROUP), "chown to the group it has");
    });
    // The bit goes quietly for a group the owner is not in.
    set_up();
    must(own("mine", USER, 7), "chown");
    isolated(|| {
        become_user(USER, GROUP, &[]);
        must(chmod("mine", 0o2755), "chmod");
        expect(mode_of("mine"), 0o755, "set-group-ID of a strange group");
    });
}

/// `access` asks for the real user; everything else for the effective one.
fn access() {
    isolated(|| {
        must(call(Sys::setresgid, [GROUP, 0, 0].map(u64::from)), "gid");
        must(call(Sys::setresuid, [USER, 0, 0].map(u64::from)), "uid");
        let secret = named("secret");
        let check = |flags: u64| call(Sys::faccessat2, [CWD, at(&secret), 4, flags]);
        expect(check(0), Err(EACCES), "access for the real user");
        must(check(AT_EACCESS), "access for the effective user");
        must(open("secret", 0), "open by the effective user");
    });
    isolated(|| {
        must(call(Sys::setfsuid, [u64::from(USER)]), "setfsuid");
        expect(
            open("secret", 0),
            Err(EACCES),
            "open with a user's filesystem id",
        );
    });
}

/// What a process keeps from others of its own user.
fn inspection() {
    isolated(|| {
        become_user(USER, GROUP, &[]);
        let child = |dumpable: bool| {
            let (read, write) = sys::pipe_pair();
            let child = sys::spawn(|| {
                let _ = call(Sys::prctl, [4, u64::from(dumpable), 0, 0, 0]);
                let _ = sys::write_all(write, b".");
                loop {
                    // SAFETY: waiting for the signal that ends this process.
                    unsafe { sys::pause() };
                }
            });
            let mut byte = [0u8];
            // SAFETY: the buffer holds the byte asked for.
            unsafe { sys::read(read, byte.as_mut_ptr().cast(), 1) };
            child
        };
        // The set user's first program has no more to hide.
        must(call(Sys::prctl, [4, 1, 0, 0, 0]), "PR_SET_DUMPABLE");
        for (dumpable, want) in [(true, None), (false, Some(EACCES))] {
            let pid = child(dumpable);
            let entry = |name: &str| format!("/proc/{pid}/{name}");
            let got = [
                done(fs::File::open(entry("environ"))).err(),
                done(fs::File::open(entry("maps"))).err(),
                done(fs::read_link(entry("cwd"))).err(),
                done(fs::read_dir(entry("fd"))).err(),
            ];
            expect(got, [want; 4], &format!("entries with dumpable {dumpable}"));
            let owner = fs::metadata(entry("environ")).map(|meta| meta.uid());
            let owner_want = if dumpable { USER } else { 0 };
            expect(owner.ok(), Some(owner_want), "the owner of an entry");
            must(done(fs::read(entry("status"))), "the status of a process");
            must(call(Sys::kill, [pid as u64, 9]), "kill");
            sys::wait(pid);
        }
    });
}

fn names() {
    let shown = || {
        let name = |name: &str| fs::read_to_string(format!("/proc/sys/kernel/{name}"));
        (
            name("hostname").unwrap_or_default(),
            name("domainname").unwrap_or_default(),
        )
    };
    let set = |sys: Sys, name: &str| call(sys, [name.as_ptr() as u64, name.len() as u64]);
    let (host, domain) = shown();
    must(set(Sys::sethostname, "tomb"), "sethostname");
    must(set(Sys::setdomainname, "example"), "setdomainname");
    expect(
        shown(),
        ("tomb\n".into(), "example\n".into()),
        "the names set",
    );
    must(
        done(fs::write("/proc/sys/kernel/hostname", "crypt\n")),
        "writing the host name",
    );
    expect(shown().0, "crypt\n".to_string(), "the name written");
    expect(
        set(Sys::sethostname, &"x".repeat(65)),
        Err(EINVAL),
        "a name that is too long",
    );
    isolated(|| {
        become_user(USER, GROUP, &[]);
        expect(
            done(fs::write("/proc/sys/kernel/hostname", "mine\n")),
            Err(EACCES),
            "writing the host name as a user",
        );
    });
    must(set(Sys::sethostname, host.trim_end()), "sethostname");
    must(set(Sys::setdomainname, domain.trim_end()), "setdomainname");
}

fn main() {
    // SAFETY: plain calls about this process alone.
    unsafe {
        umask(0o022);
        setpgid(0, 0);
    }
    set_up();
    files();
    system();
    allowed();
    set_up();
    access();
    inspection();
    names();
    let _ = fs::remove_dir_all(DIR);
}
