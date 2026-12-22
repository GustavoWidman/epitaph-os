//! Names in the lines of `/proc`: each file escapes the bytes that would end
//! a field or a line of it, and shows any other as it is. A file that has one
//! name alone escapes nothing.

use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};

use cases::corefile::PATTERN;
use cases::fail;
use cases::memory::{Region, MAP_PRIVATE, PAGE, PROT_READ};
use cases::namespaces::{inside, mount, must, with_sys, CLONE_NEWNET, CLONE_NEWUTS};
use cases::raw::{at, call, Sys};

const HERE: &str = "/tmp/escaped";
const MS_BIND: u64 = 4096;

/// What the tables of mounts escape in the path of a mount.
const PATH: &[u8] = b" \t\n\\";
/// And in what is mounted.
const SOURCE: &[u8] = b" \t\n\\#";
/// What `maps` escapes.
const LINE: &[u8] = b"\n";

fn main() {
    inside(0, || {
        must(fs::create_dir_all(HERE), HERE);
        must(mount("tmpfs", HERE, "tmpfs", 0), "a place for the test");
        for name in names() {
            mounts(&name);
            process(&name);
            sockets(&name);
            maps(&name);
        }
    });
    inside(CLONE_NEWUTS | CLONE_NEWNET, || {
        with_sys(|| names().iter().for_each(|name| alone(name)));
    });
    core_pattern();
}

/// Names with each byte that some file escapes, and some that none does, at
/// the start, at the end and next to each other.
fn names() -> Vec<Vec<u8>> {
    let mut names = vec![
        b"plain".to_vec(),
        " \t\n\\#\n\n  ##\\\\".into(),
        "a\\040b".into(),
    ];
    for byte in *b" \t\n\\#\"\x01\x7f\xff" {
        names.push(vec![byte]);
        names.push(vec![byte, b'a']);
        names.push(vec![b'a', byte]);
        names.push(vec![b'a', byte, byte, b'b', byte, b'c']);
    }
    names.push("é\u{2028}\u{1f980} ü".into());
    names
}

fn escaped(name: &[u8], special: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for byte in name {
        match special.contains(byte) {
            true => out.extend(format!("\\{byte:03o}").bytes()),
            false => out.push(*byte),
        }
    }
    out
}

fn has(file: &str, what: &[&[u8]]) {
    let (text, what) = (must(fs::read(file), file), what.concat());
    if !text.windows(what.len()).any(|part| part == what) {
        let what = what.escape_ascii();
        fail(format!("{file} has no \"{what}\": {}", text.escape_ascii()));
    }
}

fn place(name: &[u8]) -> PathBuf {
    PathBuf::from(HERE).join(OsStr::from_bytes(name))
}

fn attach(source: &[u8], target: &Path, kind: &str, flags: u64) {
    let c = |bytes: &[u8]| must(CString::new(bytes), "a name");
    let (source, target, kind) = (
        c(source),
        c(target.as_os_str().as_bytes()),
        c(kind.as_bytes()),
    );
    let args = [at(&source), at(&target), at(&kind), flags, 0];
    must(call(Sys::mount, args), "mount");
}

fn detach(target: &Path) {
    let target = must(CString::new(target.as_os_str().as_bytes()), "a name");
    must(call(Sys::umount2, [at(&target), 0]), "umount");
}

/// A mount of `name` on `name`, and one that shows a directory `name`.
fn mounts(name: &[u8]) {
    let target = place(name);
    let shown = place(b"shown");
    must(fs::create_dir(&target), "mkdir");
    must(fs::create_dir(&shown), "mkdir");
    attach(name, &target, "tmpfs", 0);
    let on = [HERE.as_bytes(), b"/", &escaped(name, PATH)].concat();
    let of = escaped(name, SOURCE);
    has("/proc/self/mountinfo", &[b" / ", &on, b" rw"]);
    has("/proc/self/mountinfo", &[b" - tmpfs ", &of, b" rw"]);
    has("/proc/self/mounts", &[b"\n", &of, b" ", &on, b" tmpfs rw"]);
    has(
        "/proc/self/mountstats",
        &[
            b"\ndevice ",
            &of,
            b" mounted on ",
            &on,
            b" with fstype tmpfs\n",
        ],
    );
    detach(&target);

    attach(target.as_os_str().as_bytes(), &shown, "", MS_BIND);
    let part = escaped(name, PATH);
    has(
        "/proc/self/mountinfo",
        &[b" /", &part, b" /tmp/escaped/shown "],
    );
    detach(&shown);
    must(fs::remove_dir(&target), "rmdir");
    must(fs::remove_dir(&shown), "rmdir");
}

/// A process called `name`, of which it keeps 15 bytes.
fn process(name: &[u8]) {
    const PR_SET_NAME: u64 = 15;
    let name = &name[..name.len().min(15)];
    let text = must(CString::new(name), "a name");
    must(call(Sys::prctl, [PR_SET_NAME, at(&text)]), "prctl");
    let mut shown = Vec::new();
    for &byte in name {
        match byte {
            b'\n' => shown.extend(b"\\n"),
            b'\\' => shown.extend(b"\\\\"),
            byte => shown.push(byte),
        }
    }
    has("/proc/self/status", &[b"Name:\t", &shown, b"\nUmask:"]);
    // These have the name alone or between brackets, where nothing is escaped.
    has("/proc/self/comm", &[name, b"\n"]);
    has("/proc/self/stat", &[b" (", name, b") "]);
}

/// The files with nothing but the name of the host, of its domain and of an
/// interface.
fn alone(name: &[u8]) {
    for (number, file) in [
        (Sys::sethostname, "/proc/sys/kernel/hostname"),
        (Sys::setdomainname, "/proc/sys/kernel/domainname"),
    ] {
        let args = [name.as_ptr() as u64, name.len() as u64];
        must(call(number, args), "a name of the machine");
        is(file, name);
    }
    let alias = "/sys/class/net/lo/ifalias";
    must(fs::write(alias, [name, b"\n"].concat()), alias);
    is(alias, name);
}

fn is(file: &str, name: &[u8]) {
    let text = must(fs::read(file), file);
    if text != [name, b"\n"].concat() {
        let (text, name) = (text.escape_ascii(), name.escape_ascii());
        fail(format!("{file} has \"{text}\" for \"{name}\""));
    }
}

/// The pattern for the names of core dumps, which is the machine's.
fn core_pattern() {
    let was = must(fs::read(PATTERN), PATTERN);
    let name = b"/tmp/\xff-\xc3-\xc3\xa9";
    must(fs::write(PATTERN, name), PATTERN);
    let text = fs::read(PATTERN);
    must(fs::write(PATTERN, was), PATTERN);
    let text = must(text, PATTERN);
    if text != [&name[..], b"\n"].concat() {
        fail(format!("{PATTERN} has \"{}\"", text.escape_ascii()));
    }
}

/// Sockets bound to `name` as a path and as an abstract name.
fn sockets(name: &[u8]) {
    let path = place(name);
    let bound = must(UnixListener::bind(&path), "bind");
    has(
        "/proc/self/net/unix",
        &[b" ", path.as_os_str().as_bytes(), b"\n"],
    );
    drop(bound);
    must(fs::remove_file(&path), "rm");

    let abstracted = [b"escaped\0", name].concat();
    let address = must(SocketAddr::from_abstract_name(&abstracted), "an address");
    let bound = must(UnixListener::bind_addr(&address), "bind");
    has("/proc/self/net/unix", &[b" @escaped@", name, b"\n"]);
    drop(bound);
}

/// A mapping of a file called `name`.
fn maps(name: &[u8]) {
    let path = place(name);
    must(fs::write(&path, [1; PAGE]), "a file");
    let file = must(File::open(&path), "open");
    let region = must(
        Region::map(1, PROT_READ, MAP_PRIVATE, file.as_raw_fd()),
        "mmap",
    );
    let line = [HERE.as_bytes(), b"/", &escaped(name, LINE), b"\n"].concat();
    has("/proc/self/maps", &[b" ", &line]);
    has("/proc/self/smaps", &[b" ", &line, b"Size: "]);
    drop(region);
    must(fs::remove_file(&path), "rm");
}
