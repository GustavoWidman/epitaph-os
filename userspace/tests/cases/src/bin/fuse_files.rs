//! Files that a program serves through `/dev/fuse`: how the filesystem is
//! mounted, that what one does to files reaches the server, and what the
//! kernel asks again and what it remembers.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{chown, symlink, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::time::{Duration, UNIX_EPOCH};

use cases::identity::expect;
use cases::namespaces::{inside, must, umount};
use cases::raw::*;
use cases::served::{honest, mount, mount_with, open_device, Server, Setup, S_IFDIR, S_IFREG};
use cases::supervise::until;
use fuse::proto::{flags, Opcode, ReadIn};

const O_TMPFILE: i32 = 0o20000000
    | if cfg!(target_arch = "x86_64") {
        0o200000
    } else {
        0o40000
    };
const HERE: &str = "/tmp/fuse_files";
const LONG: u64 = 1000;
const RENAME_NOREPLACE: u64 = 1;
const RENAME_EXCHANGE: u64 = 2;

fn error<T>(result: std::io::Result<T>) -> Option<i32> {
    result.err().and_then(|err| err.raw_os_error())
}

fn names(dir: &str) -> Vec<String> {
    let entries = must(fs::read_dir(dir), dir);
    let name = |entry: std::io::Result<fs::DirEntry>| {
        must(entry, dir).file_name().to_string_lossy().into_owned()
    };
    let mut names: Vec<_> = entries.map(name).collect();
    names.sort();
    names
}

fn rename_with(from: &str, to: &str, how: u64) -> Result<u64, i32> {
    let (from, to) = (text(from), text(to));
    call(Sys::renameat2, [CWD, at(&from), CWD, at(&to), how])
}

/// What the mount table says, and which options `mount` refuses.
fn mounted() {
    let setup = Setup {
        options: "max_read=65536,default_permissions,allow_other".into(),
        ..Setup::default()
    };
    let server = Server::start(HERE, setup.clone(), honest());
    let table = must(fs::read_to_string("/proc/self/mountinfo"), "mountinfo");
    let line = table
        .lines()
        .find(|line| line.split(' ').nth(4) == Some(HERE));
    let last: Vec<_> = line.unwrap_or_default().rsplit(' ').take(3).collect();
    let shown = "rw,user_id=0,group_id=0,default_permissions,allow_other,max_read=65536";
    expect(
        last,
        vec![shown, "served", "fuse.served"],
        "the mount table",
    );

    let (name, mut stats) = (text(HERE), [0u64; 15]);
    must(
        call(Sys::statfs, [at(&name), stats.as_mut_ptr() as u64]),
        "statfs",
    );
    expect(
        stats[..4].to_vec(),
        vec![0x6573_5546, 4096, 1 << 20, 1 << 19],
        "statfs",
    );

    // Whoever has the descriptor may mount the filesystem at other places.
    let other = format!("{HERE}.2");
    must(fs::create_dir_all(&other), "mkdir");
    must(mount(&server.device, &other, &setup), "a second mount");
    must(fs::write(server.at("file"), "text"), "a write");
    expect(
        must(fs::read_to_string(format!("{other}/file")), "a read"),
        "text".into(),
        "the file",
    );
    must(umount(&other, 0), "umount");
    expect(
        fs::read_to_string(server.at("file")).ok(),
        Some("text".into()),
        "the first mount",
    );
    server.end();

    let device = open_device();
    let fd = device.as_raw_fd();
    let not_device = must(File::open("/dev/null"), "/dev/null");
    for wrong in [
        "rootmode=40000,user_id=0,group_id=0".into(),
        format!("fd={fd},user_id=0,group_id=0"),
        format!("fd={fd},rootmode=40000,group_id=0"),
        format!("fd={fd},rootmode=40000,user_id=0"),
        format!(
            "fd={},rootmode=40000,user_id=0,group_id=0",
            not_device.as_raw_fd()
        ),
        format!("fd={fd},rootmode=40000,user_id=0,group_id=0,frobnicate"),
        format!("fd={fd},rootmode=9,user_id=0,group_id=0"),
        format!("fd={fd},rootmode=40000,user_id=0,group_id=0,max_read=x"),
    ] {
        expect(mount_with(HERE, "fuse", 0, &wrong), Err(EINVAL), &wrong);
    }
}

/// What one does to files is what the server has, and what others see.
fn used() {
    let server = Server::start(HERE, Setup::default(), honest());
    let path = |name: &str| server.at(name);

    must(fs::create_dir(path("dir")), "mkdir");
    must(fs::write(path("dir/one"), "first"), "a new file");
    expect(
        server.tree().at("dir/one").data.clone(),
        b"first".to_vec(),
        "what it holds",
    );
    let mut end = must(
        OpenOptions::new().append(true).open(path("dir/one")),
        "append",
    );
    must(end.write_all(b", second"), "a write to the end");
    expect(
        must(fs::read_to_string(path("dir/one")), "read"),
        "first, second".into(),
        "the file",
    );

    must(
        fs::set_permissions(path("dir/one"), Permissions::from_mode(0o640)),
        "chmod",
    );
    must(chown(path("dir/one"), Some(7), Some(8)), "chown");
    let file = must(
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(path("dir/one")),
        "open",
    );
    let time = UNIX_EPOCH + Duration::new(1_234_567, 890);
    must(file.set_modified(time), "utimens");
    must(file.set_len(5), "truncate");
    must(file.set_modified(time), "utimens");
    let stat = must(fs::metadata(path("dir/one")), "stat");
    let got = (
        stat.mode(),
        stat.uid(),
        stat.gid(),
        stat.len(),
        stat.mtime(),
        stat.mtime_nsec(),
    );
    expect(got, (S_IFREG | 0o640, 7, 8, 5, 1_234_567, 890), "stat");
    let number = server.tree().find("dir/one") + 1000;
    expect(stat.ino(), number, "the number of the file");

    must(fs::hard_link(path("dir/one"), path("two")), "link");
    must(symlink("dir/one", path("link")), "symlink");
    expect(
        must(fs::read_link(path("link")), "readlink").to_str(),
        Some("dir/one"),
        "the link",
    );
    expect(
        must(fs::read(path("link")), "through the link"),
        b"first".to_vec(),
        "the file",
    );
    expect(
        must(fs::metadata(path("two")), "stat").nlink(),
        2,
        "the links",
    );
    must(fs::rename(path("two"), path("dir/two")), "rename");
    expect(
        names(&path("dir")),
        vec!["one".into(), "two".into()],
        "the directory",
    );
    must(fs::write(path("three"), "3"), "another file");
    let (two, three) = (path("dir/two"), path("three"));
    expect(
        rename_with(&two, &three, RENAME_NOREPLACE),
        Err(EEXIST),
        "to a name in use",
    );
    must(rename_with(&two, &three, RENAME_EXCHANGE), "an exchange");
    expect(
        must(fs::read(&two), "read"),
        b"3".to_vec(),
        "what was exchanged",
    );

    // A file without a name lives as long as it is open.
    let mut open = must(OpenOptions::new().read(true).write(true).open(&two), "open");
    must(fs::remove_file(&two), "unlink");
    must(open.write_all(b"after"), "a write to a file without a name");
    must(open.seek(SeekFrom::Start(0)), "seek");
    let mut text = String::new();
    must(
        open.read_to_string(&mut text),
        "a read of a file without a name",
    );
    expect(text, "after".into(), "the file without a name");

    expect(
        error(fs::remove_dir(path("dir"))),
        Some(ENOTEMPTY),
        "rmdir of a full directory",
    );
    must(fs::remove_file(path("dir/one")), "unlink");
    must(fs::remove_dir(path("dir")), "rmdir");
    expect(
        names(HERE),
        vec!["link".into(), "three".into()],
        "what is left",
    );
    let unnamed = OpenOptions::new()
        .write(true)
        .custom_flags(O_TMPFILE)
        .open(HERE);
    expect(error(unnamed), Some(EOPNOTSUPP), "O_TMPFILE");
    drop((open, file, end));
    server.end();
}

/// A directory of more entries than fit in one request, read as it changes,
/// with and without what the entries are.
fn listed(flags: u64) {
    let setup = Setup {
        flags: Setup::default().flags | flags,
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    let wanted: BTreeSet<String> = (0..400).map(|i| format!("entry-{i:04}")).collect();
    for name in &wanted {
        server.tree().put(name, S_IFREG | 0o600, b"");
    }
    let got = names(HERE);
    expect(got.len(), wanted.len(), "how many entries");
    expect(got.into_iter().collect(), wanted, "the entries");
    let is_plus = flags != 0;
    expect(
        server.count(Opcode::Readdirplus) > 0,
        is_plus,
        "asked for more than names",
    );

    // The position of an entry is good for another open file.
    let dir = must(File::open(HERE), "open");
    let mut room = vec![0u8; 1024];
    let args = |dir: &File, room: &mut [u8]| {
        [
            dir.as_raw_fd() as u64,
            room.as_mut_ptr() as u64,
            room.len() as u64,
        ]
    };
    let first = must(call(Sys::getdents64, args(&dir, &mut room)), "getdents64") as usize;
    let mut last = 0;
    while last + usize::from(room[last + 16]) < first {
        last += usize::from(room[last + 16]);
    }
    let next = u64::from_ne_bytes(must(room[last + 8..][..8].try_into(), "an offset"));
    let mut rest = vec![0u8; 1024];
    let other = must(File::open(HERE), "open");
    must(
        call(Sys::lseek, [other.as_raw_fd() as u64, next, 0]),
        "lseek",
    );
    must(call(Sys::getdents64, args(&other, &mut rest)), "getdents64");
    must(call(Sys::getdents64, args(&dir, &mut room)), "getdents64");
    expect(
        room[19..29].to_vec(),
        rest[19..29].to_vec(),
        "the next entry",
    );

    // The server is asked for what the reader has room for, and at least a
    // page, or on Linux the longest name with its attributes.
    let least = [4096, 4096 + 152];
    let op = match is_plus {
        true => Opcode::Readdirplus,
        false => Opcode::Readdir,
    };
    for (size, asked) in [(1024, &least[..]), (16384, &[16384])] {
        let fresh = must(File::open(HERE), "open");
        let before = server.count(op);
        let mut room = vec![0u8; size];
        must(call(Sys::getdents64, args(&fresh, &mut room)), "getdents64");
        let sizes: Vec<u32> = server.calls(op)[before..]
            .iter()
            .map(|call| call.head::<ReadIn>().size)
            .collect();
        let is_right = matches!(sizes[..], [size] if asked.contains(&size));
        let what = format!("{size} bytes of room have it ask for {sizes:?}");
        expect(is_right, true, &what);
    }
    drop((dir, other));
    server.end();
}

/// The kernel asks again once the server's word has expired, and not before.
fn remembered() {
    let mut setup = Setup::default();
    let server = Server::start(HERE, setup.clone(), honest());
    let file = server.at("file");
    server.tree().put("file", S_IFREG | 0o600, b"12345");
    must(fs::metadata(&file), "stat");
    server.tree().at("file").data.push(b'6');
    expect(
        must(fs::metadata(&file), "stat").len(),
        6,
        "a size without a term",
    );
    server.end();

    setup.entry_valid = LONG;
    setup.attr_valid = LONG;
    let server = Server::start(HERE, setup.clone(), honest());
    server.tree().put("file", S_IFREG | 0o600, b"12345");
    must(fs::metadata(&file), "stat");
    server.forget_calls();
    server.tree().at("file").data.push(b'6');
    expect(
        must(fs::metadata(&file), "stat").len(),
        5,
        "a size that still holds",
    );
    let asked = server.count(Opcode::Lookup) + server.count(Opcode::Getattr);
    expect(asked, 0, "requests for what the kernel knows");
    expect(
        error(fs::metadata(server.at("none"))),
        Some(ENOENT),
        "a missing file",
    );
    expect(
        error(fs::metadata(server.at("none"))),
        Some(ENOENT),
        "a missing file",
    );
    expect(
        server.count_of(Opcode::Lookup, "none"),
        2,
        "a name that may come any time",
    );
    server.end();

    setup.knows_absence = true;
    let server = Server::start(HERE, setup, honest());
    expect(
        error(fs::metadata(server.at("none"))),
        Some(ENOENT),
        "a missing file",
    );
    expect(
        error(fs::metadata(server.at("none"))),
        Some(ENOENT),
        "a missing file",
    );
    expect(
        server.count_of(Opcode::Lookup, "none"),
        1,
        "a name that is known to be missing",
    );
    must(
        fs::write(server.at("none"), "text"),
        "a new file of the name",
    );
    expect(
        must(fs::read(server.at("none")), "read"),
        b"text".to_vec(),
        "the new file",
    );
    server.end();
}

/// What makes a name asks the server for it, whatever the kernel remembers.
fn made_anew() {
    let setup = Setup {
        entry_valid: LONG,
        attr_valid: LONG,
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    must(fs::write(server.at("source"), "1"), "a file");
    let plain = |result: std::io::Result<()>| result.map_err(|err| err.raw_os_error().unwrap_or(0));
    let new = |name: &str| plain(File::create_new(server.at(name)).map(drop));
    let node = |name: &str| {
        let path = text(&server.at(name));
        call(Sys::mknodat, [CWD, at(&path), 0o010600, 0]).map(drop)
    };
    type Make<'a> = &'a dyn Fn(&str) -> Result<(), i32>;
    let source = server.at("source");
    let cases: [(&str, Make); 6] = [
        ("open", &new),
        ("mkdir", &|name| plain(fs::create_dir(server.at(name)))),
        ("mknod", &node),
        ("symlink", &|name| plain(symlink("x", server.at(name)))),
        ("link", &|name| {
            plain(fs::hard_link(&source, server.at(name)))
        }),
        ("rename", &|name| {
            rename_with(&source, &server.at(name), RENAME_NOREPLACE).map(drop)
        }),
    ];
    for (name, make) in cases {
        server.tree().put(name, S_IFREG | 0o600, b"old");
        must(fs::metadata(server.at(name)), "stat");
        expect(make(name), Err(EEXIST), name);
        // Somebody else takes the name away, which the kernel does not hear.
        server.tree().remove(name);
        must(make(name), name);
    }
    server.end();
}

/// The kernel tells the server of each reference that it lets go of.
fn let_go_of(flags: u64) {
    let setup = Setup {
        flags: Setup::default().flags | flags,
        entry_valid: LONG,
        attr_valid: LONG,
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    server.tree().put("dir", S_IFDIR | 0o755, b"");
    for i in 0..50 {
        server
            .tree()
            .put(&format!("dir/{i}"), S_IFREG | 0o600, b"text");
    }
    expect(names(&server.at("dir")).len(), 50, "the entries");
    for i in 0..50 {
        must(fs::read(server.at(&format!("dir/{i}"))), "a read");
    }
    let held = must(File::open(server.at("dir/7")), "open");
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
    let known = || {
        let tree = server.tree();
        let of_name = |(&id, node): (&u64, &cases::served::Node)| (node.lookups > 0).then_some(id);
        tree.nodes
            .iter()
            .skip(1)
            .filter_map(of_name)
            .collect::<Vec<_>>()
    };
    let wanted = ["dir", "dir/7"].map(|path| server.tree().find(path));
    until("the kernel to forget", || known() == wanted);
    let mut byte = [0];
    must(held.read_at(&mut byte, 0), "a read of the open file");
    drop(held);
    until("the kernel to forget all", || {
        // The server may still have to let go of the open file.
        must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
        known().is_empty()
    });
    server.end();
}

/// The operations of the table that all filesystems go through, and what
/// those who watch the files hear of them.
fn watched() {
    let server = Server::start(HERE, Setup::default(), honest());
    cases::watch_table::check(HERE);
    server.end();
}

fn main() {
    inside(0, || {
        mounted();
        used();
        listed(0);
        listed(flags::DO_READDIRPLUS);
        remembered();
        made_anew();
        let_go_of(0);
        let_go_of(flags::DO_READDIRPLUS);
        watched();
    });
}
