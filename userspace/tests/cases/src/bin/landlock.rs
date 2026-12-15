//! Landlock: what a program may still do once it took limits on itself, with
//! files, TCP ports and the processes outside.

use std::ffi::c_int;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::symlink;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::process::Command;

use cases::identity::{expect, must, PR_SET_NO_NEW_PRIVS};
use cases::raw::{
    at, call, text, Sys, CWD, E2BIG, EACCES, EBADF, EBADFD, EFAULT, EINVAL, ENOMSG, ENOTTY, EPERM,
    EXDEV,
};
use cases::{fail, sys};

const EXECUTE: u64 = 1 << 0;
const WRITE_FILE: u64 = 1 << 1;
const READ_FILE: u64 = 1 << 2;
const READ_DIR: u64 = 1 << 3;
const REMOVE_DIR: u64 = 1 << 4;
const REMOVE_FILE: u64 = 1 << 5;
const MAKE_CHAR: u64 = 1 << 6;
const MAKE_DIR: u64 = 1 << 7;
const MAKE_REG: u64 = 1 << 8;
const MAKE_SOCK: u64 = 1 << 9;
const MAKE_FIFO: u64 = 1 << 10;
const MAKE_SYM: u64 = 1 << 12;
const REFER: u64 = 1 << 13;
const TRUNCATE: u64 = 1 << 14;
const IOCTL_DEV: u64 = 1 << 15;
const EVERY: u64 = (1 << 16) - 1;

const BIND_TCP: u64 = 1 << 0;
const CONNECT_TCP: u64 = 1 << 1;
const ABSTRACT_SOCKET: u64 = 1 << 0;
const SIGNAL: u64 = 1 << 1;

const PATH_BENEATH: u64 = 1;
const NET_PORT: u64 = 2;

const O_PATH: u64 = 0o10000000;
const RENAME_EXCHANGE: u64 = 2;
const HERE: &str = "/tmp/landlock";

fn errno<T>(result: io::Result<T>) -> Result<T, i32> {
    result.map_err(|err| err.raw_os_error().unwrap_or(0))
}

fn path(name: &str) -> String {
    format!("{HERE}/{name}")
}

/// Runs `test` in a process of its own, whose limits end with it.
fn limited(what: &str, test: impl FnOnce()) {
    let child = sys::spawn(|| {
        test();
        0
    });
    expect(sys::wait(child), 0, what);
}

fn create(attr: [u64; 3], size: u64, flags: u64) -> Result<OwnedFd, i32> {
    let args = [attr.as_ptr() as u64, size, flags];
    let fd = call(Sys::landlock_create_ruleset, args)?;
    // SAFETY: the call returned a new descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as i32) })
}

fn add_beneath(ruleset: i32, fd: i32, rights: u64) -> Result<u64, i32> {
    let attr = [rights as u32, (rights >> 32) as u32, fd as u32];
    let args = [ruleset as u64, PATH_BENEATH, attr.as_ptr() as u64, 0];
    call(Sys::landlock_add_rule, args)
}

fn add_port(ruleset: i32, port: u64, rights: u64) -> Result<u64, i32> {
    let attr = [rights, port];
    let args = [ruleset as u64, NET_PORT, attr.as_ptr() as u64, 0];
    call(Sys::landlock_add_rule, args)
}

/// Opens `name` only to name it. The C library takes `O_PATH` for an access
/// mode, which the standard library chooses itself.
fn open_path(name: &str) -> OwnedFd {
    let fd = must(call(Sys::openat, [CWD, at(&text(name)), O_PATH]), name);
    // SAFETY: the call returned a new descriptor.
    unsafe { OwnedFd::from_raw_fd(fd as i32) }
}

struct Rules(OwnedFd);

impl Rules {
    fn new(fs: u64, net: u64, scoped: u64) -> Rules {
        Rules(must(create([fs, net, scoped], 24, 0), "a ruleset"))
    }

    fn files(fs: u64) -> Rules {
        Rules::new(fs, 0, 0)
    }

    fn beneath(self, name: &str, rights: u64) -> Rules {
        let file = open_path(&path(name));
        let added = add_beneath(self.0.as_raw_fd(), file.as_raw_fd(), rights);
        expect(added, Ok(0), name);
        self
    }

    fn port(self, port: u16, rights: u64) -> Rules {
        let added = add_port(self.0.as_raw_fd(), port.into(), rights);
        expect(added, Ok(0), "a rule on a port");
        self
    }

    fn enforce(&self) {
        expect(
            call(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1]),
            Ok(0),
            "no new privileges",
        );
        expect(restrict(self.0.as_raw_fd(), 0), Ok(0), "the limits");
    }
}

fn restrict(ruleset: i32, flags: u64) -> Result<u64, i32> {
    call(Sys::landlock_restrict_self, [ruleset as u64, flags])
}

fn write(name: &str) -> Result<(), i32> {
    let file = errno(OpenOptions::new().write(true).open(path(name)))?;
    errno((&file).write_all(b"more")).map(|_| ())
}

fn read(name: &str) -> Result<usize, i32> {
    errno(fs::read(path(name))).map(|bytes| bytes.len())
}

fn list(name: &str) -> Result<(), i32> {
    errno(fs::read_dir(path(name))).map(|_| ())
}

fn rename(from: &str, to: &str) -> Result<(), i32> {
    errno(fs::rename(path(from), path(to)))
}

fn exchange(a: &str, b: &str) -> Result<u64, i32> {
    let (a, b) = (text(&path(a)), text(&path(b)));
    call(Sys::renameat2, [CWD, at(&a), CWD, at(&b), RENAME_EXCHANGE])
}

fn link(from: &str, to: &str) -> Result<(), i32> {
    errno(fs::hard_link(path(from), path(to)))
}

/// The files of a test, gone and made again.
fn tree(files: &[&str]) {
    let _ = fs::remove_dir_all(HERE);
    for file in files {
        let file = path(file);
        let dir = file.rsplit_once('/').map_or("", |(dir, _)| dir);
        must(errno(fs::create_dir_all(dir)), dir);
        if file != format!("{dir}/") {
            must(errno(fs::write(&file, "some text")), &file);
        }
    }
}

fn interface() {
    let ask = |attr: u64, size, flags| call(Sys::landlock_create_ruleset, [attr, size, flags]);
    let version = must(ask(0, 0, 1), "the version");
    expect(version >= 7, true, "the version is 7 or more");
    let attr = [READ_FILE, 0, 0, 0];
    let here = attr.as_ptr() as u64;
    expect(ask(here, 0, 1), Err(EINVAL), "the version with a structure");
    expect(ask(0, 24, 1), Err(EINVAL), "the version with a size");
    expect(ask(0, 0, 1 << 30), Err(EINVAL), "a flag nobody knows");
    expect(ask(0, 24, 0), Err(EFAULT), "no structure");
    expect(ask(here, 7, 0), Err(EINVAL), "a size too small");
    expect(ask(here, 4097, 0), Err(E2BIG), "a size too large");
    let none = |fs, net, scoped| create([fs, net, scoped], 24, 0).err();
    expect(none(0, 0, 0), Some(ENOMSG), "nothing to handle");
    expect(none(1 << 40, 0, 0), Some(EINVAL), "a right on files");
    expect(none(0, 1 << 40, 0), Some(EINVAL), "a right on ports");
    expect(none(0, 0, 1 << 40), Some(EINVAL), "a scope");
    for size in [8, 16, 24, 32] {
        let fd = must(ask(here, size, 0), "a structure of another kernel");
        sys_close(fd);
    }
    let tail = [READ_FILE, 0, 0, 0, 0, 0, 1];
    let long = ask(tail.as_ptr() as u64, 56, 0);
    expect(long, Err(E2BIG), "a field nobody knows");

    tree(&["dir/", "file"]);
    let ruleset = Rules::new(READ_FILE | READ_DIR, BIND_TCP, 0).0;
    let ruleset = ruleset.as_raw_fd();
    let (dir, file) = (open_path(&path("dir")), open_path(&path("file")));
    let (dir, file) = (dir.as_raw_fd(), file.as_raw_fd());
    let shown = fs::read_link(format!("/proc/self/fd/{ruleset}"));
    let shown = shown.map(|shown| shown.to_string_lossy().into_owned());
    expect(
        shown.ok().as_deref(),
        Some("anon_inode:[landlock-ruleset]"),
        "the name",
    );
    let cloexec = call(Sys::fcntl, [ruleset as u64, 1]);
    expect(cloexec, Ok(1), "FD_CLOEXEC");
    let mut byte = 0u8;
    let into = &raw mut byte as u64;
    let got = call(Sys::read, [ruleset as u64, into, 1]);
    expect(got, Err(EINVAL), "a read of a ruleset");

    expect(add_beneath(-1, dir, READ_FILE), Err(EBADF), "no ruleset");
    expect(
        add_beneath(dir, dir, READ_FILE),
        Err(EBADF),
        "O_PATH for one",
    );
    let null = must(errno(File::open("/dev/null")), "/dev/null");
    let null = null.as_raw_fd();
    expect(add_beneath(null, dir, READ_FILE), Err(EBADFD), "a device");
    expect(add_beneath(ruleset, dir, 0), Err(ENOMSG), "no right");
    expect(
        add_beneath(ruleset, -1, WRITE_FILE),
        Err(EINVAL),
        "not handled",
    );
    expect(add_beneath(ruleset, -1, READ_FILE), Err(EBADF), "no file");
    expect(
        add_beneath(ruleset, ruleset, READ_FILE),
        Err(EBADFD),
        "a ruleset for a file",
    );
    let (stream, _other) = must(errno(UnixStream::pair()), "a socket");
    expect(
        add_beneath(ruleset, stream.as_raw_fd(), READ_FILE),
        Err(EBADFD),
        "a socket for a file",
    );
    expect(
        add_beneath(ruleset, file, READ_DIR),
        Err(EINVAL),
        "to list a file",
    );
    expect(add_beneath(ruleset, file, READ_FILE), Ok(0), "a file");
    expect(add_port(ruleset, 80, 0), Err(ENOMSG), "no right");
    expect(
        add_port(ruleset, 80, CONNECT_TCP),
        Err(EINVAL),
        "not handled",
    );
    expect(
        add_port(ruleset, 1 << 16, BIND_TCP),
        Err(EINVAL),
        "port 65536",
    );
    let attr = [BIND_TCP, 80];
    let attr = attr.as_ptr() as u64;
    let rule = |kind, attr, flags| {
        let args = [ruleset as u64, kind, attr, flags];
        call(Sys::landlock_add_rule, args)
    };
    expect(rule(3, attr, 0), Err(EINVAL), "a kind nobody knows");
    expect(rule(NET_PORT, attr, 1), Err(EINVAL), "a flag for a rule");
    expect(rule(NET_PORT, 0, 0), Err(EFAULT), "no rule");

    limited("who may", || {
        expect(restrict(-1, 0), Err(EBADF), "no ruleset");
        expect(restrict(null, 0), Err(EBADFD), "a device");
        expect(restrict(ruleset, 1 << 30), Err(EINVAL), "a flag");
        expect(call(Sys::setresuid, [1000; 3]), Ok(0), "setresuid");
        expect(restrict(ruleset, 0), Err(EPERM), "without privileges");
        expect(call(Sys::prctl, [PR_SET_NO_NEW_PRIVS, 1]), Ok(0), "prctl");
        for _ in 0..16 {
            expect(restrict(ruleset, 0), Ok(0), "a layer");
        }
        expect(restrict(ruleset, 0), Err(E2BIG), "the 17th");
    });
}

fn sys_close(fd: u64) {
    // SAFETY: the caller made the descriptor and has no other use for it.
    unsafe { sys::close(fd as c_int) };
}

fn files() {
    tree(&["open/file", "open/deep/file", "shut/file", "shut/one"]);
    let before = OpenOptions::new()
        .write(true)
        .read(true)
        .open(path("shut/file"));
    let before = must(errno(before), "shut/file");
    limited("files", || {
        Rules::files(EXECUTE | WRITE_FILE | READ_FILE | READ_DIR)
            .beneath("open", READ_FILE | READ_DIR)
            .beneath("open/deep", WRITE_FILE)
            .beneath("shut/one", READ_FILE)
            .enforce();
        expect(read("open/file"), Ok(9), "a file beneath a rule");
        expect(write("open/file"), Err(EACCES), "to write it");
        expect(write("open/deep/file"), Ok(()), "two rules, to write");
        expect(read("open/deep/file"), Ok(9), "two rules, to read");
        expect(list("open/deep"), Ok(()), "a directory");
        expect(read("shut/file"), Err(EACCES), "a file without a rule");
        expect(read("shut/one"), Ok(9), "a rule on a file");
        expect(list("shut"), Err(EACCES), "another directory");
        expect(list(".."), Err(EACCES), "one above");
        expect(read("shut/none"), Err(2), "no file");
        let there = fs::metadata(path("shut/file")).map(|meta| meta.len());
        expect(errno(there), Ok(9), "stat needs no right");
        drop(open_path(&path("shut/file")));
        expect(errno((&before).write_all(b"old")), Ok(()), "one open");
        let again = format!("/proc/self/fd/{}", before.as_raw_fd());
        expect(
            errno(File::open(again)).err(),
            Some(EACCES),
            "to open it again",
        );
        let made = errno(File::create(path("open/new"))).err();
        expect(made, Some(EACCES), "to write what it makes");
        expect(read("open/new"), Ok(0), "which is there");
        let run = errno(Command::new("/bin/busybox").arg("true").status());
        expect(run.err(), Some(EACCES), "a program");
    });
    limited("a program", || {
        let file = path("shut/file");
        Rules::files(READ_FILE | WRITE_FILE)
            .beneath("../..", READ_FILE)
            .enforce();
        let status = Command::new("/bin/busybox")
            .args(["sh", "-c", &format!("cat {file} && ! echo > {file}")])
            .status();
        let status = must(errno(status), "a program").code();
        expect(status, Some(0), "what a program it runs may do");
    });
}

fn names() {
    tree(&["may/file", "may/dir/", "not/file", "not/dir/"]);
    let make = MAKE_DIR | MAKE_REG | MAKE_SOCK | MAKE_FIFO | MAKE_SYM | MAKE_CHAR;
    let node = |name: &str, kind: u64| {
        let name = text(&path(name));
        call(Sys::mknodat, [CWD, at(&name), kind | 0o644, 0x103])
    };
    let tries = |dir: &str| {
        let name = |name: &str| path(&format!("{dir}/{name}"));
        [
            errno(fs::create_dir(name("new"))).err(),
            errno(File::create(name("regular"))).err(),
            node(&format!("{dir}/fifo"), 0o010000).err(),
            node(&format!("{dir}/null"), 0o020000).err(),
            errno(symlink("file", name("link"))).err(),
            errno(UnixListener::bind(name("socket"))).err(),
            errno(fs::remove_file(name("file"))).err(),
            errno(fs::remove_dir(name("dir"))).err(),
            errno(fs::rename(name("link"), name("fifo"))).err(),
        ]
    };
    limited("names", || {
        Rules::files(make | REMOVE_DIR | REMOVE_FILE)
            .beneath("may", make | REMOVE_DIR | REMOVE_FILE)
            .enforce();
        expect(tries("may"), [None; 9], "names beneath a rule");
        let mut denied = [Some(EACCES); 9];
        // The link was never made.
        denied[8] = Some(2);
        expect(tries("not"), denied, "names elsewhere");
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path("not/file"));
        expect(
            errno(file).err(),
            None,
            "O_CREAT of what is there makes nothing",
        );
    });
}

fn moves() {
    tree(&["a/one", "a/two", "b/one", "b/dir/", "c/"]);
    limited("a right nobody handles", || {
        Rules::files(READ_DIR).beneath("a", READ_DIR).enforce();
        expect(rename("b/one", "b/two"), Ok(()), "within a directory");
        expect(rename("b/two", "b/one"), Ok(()), "and back");
        expect(rename("b/one", "c/one"), Err(EXDEV), "into another");
        expect(link("b/one", "c/one"), Err(EXDEV), "a link in another");
        expect(link("b/one", "b/two"), Ok(()), "a link beside it");
    });
    tree(&["a/one", "a/two", "a/dir/", "b/one", "b/dir/", "c/"]);
    limited("the right to move", || {
        Rules::files(REFER | MAKE_REG | REMOVE_FILE)
            .beneath("a", REFER | MAKE_REG | REMOVE_FILE)
            .beneath("b", REFER | MAKE_REG)
            .beneath("c", MAKE_REG | REMOVE_FILE)
            .enforce();
        expect(rename("a/one", "b/new"), Ok(()), "out of a, into b");
        expect(rename("b/new", "a/one"), Err(EACCES), "out of b");
        expect(link("b/new", "a/one"), Ok(()), "a link removes nothing");
        expect(rename("a/one", "c/one"), Err(EXDEV), "into c");
        expect(rename("a/two", "b/one"), Err(EACCES), "in place of one");
        expect(exchange("a/two", "b/one"), Err(EACCES), "an exchange");
        expect(rename("a/dir", "b/new dir"), Ok(()), "a directory");
        // Files could be removed from it there.
        expect(rename("b/dir", "a/dir"), Err(EXDEV), "one out of b");
    });
    tree(&["open/one", "shut/one", "shut/own", "shut/dir/"]);
    limited("rights that a move would win", || {
        let handled = REFER | READ_FILE | READ_DIR;
        Rules::files(handled)
            .beneath("", REFER)
            .beneath("open", handled)
            .beneath("shut/own", READ_FILE)
            .enforce();
        expect(rename("shut/one", "open/two"), Err(EXDEV), "a file");
        expect(link("shut/one", "open/two"), Err(EXDEV), "a link");
        expect(rename("shut/dir", "open/dir"), Err(EXDEV), "a directory");
        expect(exchange("open/one", "shut/one"), Err(EXDEV), "an exchange");
        expect(rename("shut/own", "open/own"), Ok(()), "one that had them");
        expect(rename("open/one", "shut/two"), Ok(()), "to lose them");
        expect(read("shut/two"), Err(EACCES), "which it did");
    });
}

fn truncation() {
    tree(&["open", "shut", "kept"]);
    let before = OpenOptions::new().write(true).open(path("kept"));
    let before = must(errno(before), "kept");
    limited("truncation", || {
        Rules::files(TRUNCATE).beneath("open", TRUNCATE).enforce();
        let cut = |name: &str| call(Sys::truncate, [at(&text(&path(name))), 3]);
        expect(cut("open"), Ok(0), "truncate");
        expect(cut("shut"), Err(EACCES), "truncate without a rule");
        let after = OpenOptions::new().write(true).open(path("shut"));
        let after = must(errno(after), "shut");
        expect(errno(after.set_len(3)), Err(EACCES), "ftruncate");
        expect(errno(before.set_len(3)), Ok(()), "of one open before");
        let empty = |name: &str| {
            let mut options = OpenOptions::new();
            errno(options.write(true).truncate(true).open(path(name))).err()
        };
        expect(empty("open"), None, "O_TRUNC");
        expect(empty("shut"), Some(EACCES), "O_TRUNC without a rule");
        expect(read("shut"), Ok(9), "which left the file alone");
    });
}

fn devices() {
    const TCGETS: u64 = 0x5401;
    const FIONCLEX: u64 = 0x5450;
    const FIONBIO: u64 = 0x5421;
    let ioctl = |file: &File, cmd: u64| {
        let mut room = [0u64; 8];
        let args = [file.as_raw_fd() as u64, cmd, room.as_mut_ptr() as u64];
        call(Sys::ioctl, args)
    };
    let open = || must(errno(File::open("/dev/null")), "/dev/null");
    let before = open();
    limited("devices", || {
        Rules::files(IOCTL_DEV).enforce();
        let after = open();
        expect(ioctl(&before, TCGETS), Err(ENOTTY), "one open before");
        expect(ioctl(&after, TCGETS), Err(EACCES), "an ioctl");
        expect(ioctl(&after, FIONCLEX), Ok(0), "one for any descriptor");
        expect(ioctl(&after, FIONBIO), Ok(0), "another");
        let file = must(errno(File::open("/proc/self/stat")), "a file");
        expect(ioctl(&file, TCGETS), Err(ENOTTY), "one of a file");
    });
}

fn mounts() {
    tree(&["real/file", "view/", "other/"]);
    let mount = |from: &str, to: &str, kind: &str, flags: u64| {
        let (from, to, kind) = (text(from), text(to), text(kind));
        call(Sys::mount, [at(&from), at(&to), at(&kind), flags, 0])
    };
    let (real, view, other) = (path("real"), path("view"), path("other"));
    must(mount(&real, &view, "", 4096), "a bind mount");
    limited("mounts", || {
        Rules::files(READ_FILE).beneath("real", READ_FILE).enforce();
        expect(read("view/file"), Ok(9), "a file through another mount");
        let tmpfs = mount("tmpfs", &other, "tmpfs", 0);
        expect(tmpfs, Err(EPERM), "to mount something");
        let gone = call(Sys::umount2, [at(&text(&view)), 0]);
        expect(gone, Err(EPERM), "to unmount something");
    });
    limited("mounts and a rule above", || {
        Rules::files(READ_FILE).beneath("view", READ_FILE).enforce();
        expect(read("real/file"), Ok(9), "what is mounted is the same");
    });
    must(call(Sys::umount2, [at(&text(&view)), 0]), "umount");
    must(mount("tmpfs", &view, "tmpfs", 0), "a tmpfs");
    must(errno(fs::write(path("view/file"), "some text")), "a file");
    limited("a covered directory", || {
        Rules::files(READ_FILE | REFER)
            .beneath("", READ_FILE)
            .enforce();
        expect(read("view/file"), Ok(9), "a rule above the mount");
    });
    limited("no limits on files", || {
        Rules::new(0, BIND_TCP, 0).enforce();
        expect(mount("tmpfs", &other, "tmpfs", 0), Ok(0), "a mount");
        must(call(Sys::umount2, [at(&text(&other)), 0]), "umount");
    });
    must(call(Sys::umount2, [at(&text(&view)), 0]), "umount");
}

fn ports() {
    let listen = |port: u16| errno(TcpListener::bind(("127.0.0.1", port)));
    let open = must(listen(0), "a listener");
    let shut = must(listen(0), "another");
    let port = |listener: &TcpListener| must(errno(listener.local_addr()), "a port").port();
    let (open_port, shut_port) = (port(&open), port(&shut));
    let free = port(&must(listen(0), "a port for later"));
    limited("ports", || {
        Rules::new(0, BIND_TCP | CONNECT_TCP, 0)
            .port(open_port, CONNECT_TCP)
            .port(free, BIND_TCP)
            .enforce();
        let connect = |port: u16| errno(TcpStream::connect(("127.0.0.1", port))).err();
        expect(connect(open_port), None, "a port with a rule");
        expect(connect(shut_port), Some(EACCES), "one without");
        expect(connect(free), Some(EACCES), "one that is only to bind");
        expect(listen(free).err(), None, "to bind it");
        expect(listen(0).err(), Some(EACCES), "to bind any");
        let six = errno(TcpListener::bind(("::1", shut_port))).err();
        expect(six, Some(EACCES), "to bind one of IPv6");
        let udp = std::net::UdpSocket::bind(("127.0.0.1", shut_port));
        let udp = must(errno(udp), "UDP is free");
        let sent = udp.connect(("127.0.0.1", shut_port));
        expect(errno(sent), Ok(()), "to connect it too");
    });
}

fn scopes() {
    let name = |name: &str| must(errno(SocketAddr::from_abstract_name(name)), name);
    let outside = must(
        errno(UnixListener::bind_addr(&name("landlock-out"))),
        "listen",
    );
    let mail = must(
        errno(UnixDatagram::bind_addr(&name("landlock-mail"))),
        "mail",
    );
    // SAFETY: plain libc call.
    let me = unsafe { sys::getpid() };
    let signal = |pid: i32| call(Sys::kill, [pid as u64, 0]);
    limited("scopes", || {
        let before = must(errno(UnixDatagram::unbound()), "a socket");
        must(errno(before.connect_addr(&name("landlock-mail"))), "mail");
        Rules::new(0, 0, ABSTRACT_SOCKET | SIGNAL).enforce();
        expect(signal(me), Err(EPERM), "a signal to a process outside");
        // SAFETY: plain libc call.
        expect(signal(unsafe { sys::getpid() }), Ok(0), "one to itself");
        let child = sys::spawn(|| {
            // SAFETY: plain libc call.
            expect(signal(unsafe { sys::getppid() }), Ok(0), "one within");
            0
        });
        expect(sys::wait(child), 0, "a process in the same domain");
        let connect = errno(UnixStream::connect_addr(&name("landlock-out")));
        expect(connect.err(), Some(EPERM), "an abstract socket outside");
        let fresh = must(errno(UnixDatagram::unbound()), "a socket");
        let sent = errno(fresh.send_to_addr(b"x", &name("landlock-mail")));
        expect(sent, Err(EPERM), "a datagram to one");
        expect(errno(before.send(b"x")), Ok(1), "one over an old way");
        let again = errno(before.send_to_addr(b"x", &name("landlock-mail")));
        expect(again, Ok(1), "and by the name");
        let within = UnixListener::bind_addr(&name("landlock-in"));
        let _within = must(errno(within), "listen within");
        let connect = errno(UnixStream::connect_addr(&name("landlock-in")));
        expect(connect.err(), None, "one within");
        let nested = sys::spawn(|| {
            Rules::new(0, 0, SIGNAL).enforce();
            let connect = errno(UnixStream::connect_addr(&name("landlock-in")));
            expect(connect.err(), None, "one a layer above");
            // SAFETY: plain libc call.
            let up = signal(unsafe { sys::getppid() });
            expect(up, Err(EPERM), "a signal a layer above");
            0
        });
        expect(sys::wait(nested), 0, "a domain within");
    });
    drop((outside, mail));
}

fn inspection() {
    // SAFETY: plain libc call.
    let me = unsafe { sys::getpid() };
    let secret = [7u8; 8];
    let peek = move |pid: i32, from: u64| {
        let mut copy = [0u8; 8];
        let mine = [copy.as_mut_ptr() as u64, 8];
        let theirs = [from, 8];
        let args = [
            pid as u64,
            mine.as_ptr() as u64,
            1,
            theirs.as_ptr() as u64,
            1,
            0,
        ];
        call(Sys::process_vm_readv, args)
    };
    let from = secret.as_ptr() as u64;
    limited("inspection", || {
        expect(peek(me, from), Ok(8), "a process outside, at first");
        Rules::new(0, BIND_TCP, 0).enforce();
        expect(peek(me, from), Err(EPERM), "once there are limits");
        let program = errno(fs::read_link(format!("/proc/{me}/exe"))).err();
        expect(program, Some(EACCES), "its program");
        // SAFETY: plain libc call.
        let inside = unsafe { sys::getpid() };
        let child = sys::spawn(move || {
            expect(peek(inside, from), Ok(8), "one with the same limits");
            Rules::new(0, BIND_TCP, 0).enforce();
            expect(peek(inside, from), Err(EPERM), "one with fewer");
            0
        });
        expect(sys::wait(child), 0, "a process within");
    });
}

/// Limits are a thread's own, and those it starts have them.
fn threads() {
    tree(&["file"]);
    limited("threads", || {
        let (go, wait) = std::sync::mpsc::channel::<()>();
        let before = std::thread::spawn(move || {
            let _ = wait.recv();
            read("file")
        });
        Rules::files(EVERY).enforce();
        let after = std::thread::spawn(|| read("file"));
        let join = |thread: std::thread::JoinHandle<_>| {
            thread.join().unwrap_or_else(|_| fail("a thread panicked"))
        };
        expect(join(after), Err(EACCES), "a thread made after");
        let _ = go.send(());
        expect(join(before), Ok(9), "one made before");
        let error = Command::new("/bin/busybox").arg("true").exec();
        expect(error.raw_os_error(), Some(EACCES), "execve");
    });
}

fn main() {
    interface();
    files();
    names();
    moves();
    truncation();
    devices();
    mounts();
    ports();
    scopes();
    inspection();
    threads();
    let _ = fs::remove_dir_all(HERE);
}
