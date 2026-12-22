//! Names in the lines of `/proc`: each file escapes the bytes that would end
//! a field or a line of it, and shows any other as it is.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use cases::fail;
use cases::memory::{Region, MAP_PRIVATE, PAGE, PROT_READ};
use cases::namespaces::{inside, mount, must};

const HERE: &str = "/tmp/escaped";

/// What `maps` escapes.
const LINE: &[u8] = b"\n";

fn main() {
    inside(0, || {
        must(fs::create_dir_all(HERE), HERE);
        must(mount("tmpfs", HERE, "tmpfs", 0), "a place for the test");
        for name in names() {
            maps(&name);
        }
    });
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
