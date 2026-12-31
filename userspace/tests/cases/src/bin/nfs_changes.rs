//! Changes in a mounted directory of an NFS server: the server has what programs
//! write, name and set here, and whoever opens a file finds what others wrote on
//! either side. The server is Linux on a machine beside.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{
    chown, symlink, FileExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::path::Path;
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime};

use cases::fail;
use cases::namespaces::{must, umount, MS_RDONLY, MS_REMOUNT};
use cases::nfs_beside::{error, numbers, serve, serves, try_mount, Beside, AT, BELOW};
use cases::nfs_use::{as_user, drop_caches, entries, in_pieces, same, soon, Mapped, ACTIMEO};
use cases::raw::{call, Sys};
use cases::turns::is_epitaph;
use cases::watches::{shown, Inotify, IN_ALL_EVENTS};

const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;
const ENOSPC: i32 = 28;
const EROFS: i32 = 30;
const ENOTEMPTY: i32 = 39;
const O_DIRECT: i32 = if cfg!(target_arch = "x86_64") {
    0o40000
} else {
    0o200000
};

fn at(name: &str) -> String {
    format!("{AT}/{name}")
}

pub fn main() {
    if serves() {
        return serve();
    }
    let mut beside = Beside::find();
    beside.order("mkdir -m 777 open; cp /bin/busybox .");
    must(fs::create_dir_all(AT), AT);
    let version = |minor| format!("vers=4.{minor},{ACTIMEO}");
    for minor in [2, 1] {
        mount(&version(minor));
        must(fs::create_dir(at("d")), "mkdir");
        made(&mut beside);
        written(&mut beside);
        cut(&mut beside);
        appended(&mut beside);
        only_written(&mut beside);
        mapped(&mut beside);
        named(&mut beside);
        still_open(&mut beside);
        heard();
        attributes(&mut beside);
        by_turns(&mut beside);
        by_many(&mut beside);
        if minor == 2 {
            full(&mut beside);
            restarted(&mut beside);
        }
        must(fs::remove_dir_all(at("d")), "rm -r");
        assert!(!beside.order("ls").contains("d\n"));
        must(umount(AT, 0), "umount");
    }
    saved_at_the_end(&mut beside, &version(2));
    remounted(&version(2));
}

/// Mounts all that the server has, to be changed.
fn mount(options: &str) {
    must(try_mount("/", options, 0), options);
}

/// What a file of the server has.
fn there(beside: &mut Beside, name: &str) -> String {
    beside.order(&format!("cat {name}"))
}

fn made(beside: &mut Beside) {
    let name = at("d/made");
    let mut file = must(File::create(&name), "create");
    must(file.write_all(b"one\n"), "write");
    // It is there for others here at once, and for all once it is closed.
    assert_eq!(must(fs::read(&name), "read"), b"one\n");
    assert_eq!(must(file.metadata(), "fstat").len(), 4);
    drop(file);
    assert_eq!(there(beside, "d/made"), "one\n");
    let stat = beside.order("stat -c '%a %u %g %s' d/made");
    assert_eq!(stat, "644 0 0 4\n");

    // For its maker alone, with the permissions and the time of now.
    let alone = |mode: u32| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true).mode(mode);
        options.open(at("d/alone"))
    };
    let before = beside.order("date +%s");
    let mut file = must(alone(0o4640), "O_EXCL");
    must(file.write_all(b"alone"), "write");
    drop(file);
    assert_eq!(error(alone(0o600)), EEXIST);
    assert_eq!(beside.order("stat -c '%a %s' d/alone"), "4640 5\n");
    let time = |text: &str| text.trim().parse::<i64>().unwrap_or(-1);
    let (before, set) = (time(&before), beside.order("stat -c %X d/alone"));
    assert!((before..before + 30).contains(&time(&set)), "{set}");

    let mut file = must(File::create(&name), "O_TRUNC");
    assert_eq!(there(beside, "d/made"), "");
    must(file.write_all(b"other"), "write");
    drop(file);
    assert_eq!(there(beside, "d/made"), "other");
    // Somebody else made it, which is not known here.
    assert_eq!(error(fs::metadata(at("d/theirs"))), ENOENT);
    beside.order("echo theirs > d/theirs");
    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).create(true);
    let mut text = String::new();
    let mut file = must(options.open(at("d/theirs")), "O_CREAT");
    must(file.read_to_string(&mut text), "read");
    assert_eq!(text, "theirs\n");
    assert_eq!(error(File::create(at("d"))), EISDIR);
    assert_eq!(error(File::create(at("d/made/x"))), ENOTDIR);

    // What a process may not read it may still have opened as it made it.
    as_user(1000, 100, || {
        let made = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o0)
            .open(at("open/secret"));
        let mut file = must(made, "a file of mode 0");
        must(file.write_all(b"secret"), "write");
        must(file.seek(SeekFrom::Start(0)), "lseek");
        let mut text = String::new();
        must(file.read_to_string(&mut text), "read");
        assert_eq!(text, "secret");
        drop(file);
        assert_eq!(error(File::open(at("open/secret"))), EACCES);
        assert_eq!(error(File::create(at("d/none"))), EACCES);
        assert_eq!(error(fs::create_dir(at("d/none"))), EACCES);
    });
    assert_eq!(
        beside.order("stat -c '%a %u %g %s' open/secret"),
        "0 1000 100 6\n"
    );
    must(fs::remove_file(at("open/secret")), "unlink");
}

fn written(beside: &mut Beside) {
    const COUNT: usize = 400_000;
    let numbers = numbers(COUNT);
    let file = must(File::create_new(at("d/big")), "create");
    // Pieces that begin and end in the middle of pages.
    for (turn, piece) in numbers.chunks(70_001).enumerate() {
        must(file.write_all_at(piece, turn as u64 * 70_001), "pwrite");
    }
    must(file.sync_all(), "fsync");
    beside.has_numbers("d/big", COUNT);
    let open = must(
        OpenOptions::new().read(true).write(true).open(at("d/big")),
        "open",
    );
    same("from memory", &in_pieces(&open, 65_536), &numbers);
    drop_caches();
    same("from the server", &in_pieces(&open, 65_537), &numbers);

    // Parts of pages that are not in memory.
    drop_caches();
    let mut changed = numbers.clone();
    for start in (100..numbers.len() - 100).step_by(99_991) {
        must(open.write_all_at(b"#######", start as u64), "pwrite");
        changed[start..start + 7].copy_from_slice(b"#######");
    }
    same("with changes", &in_pieces(&open, 1 << 20), &changed);
    must(open.sync_data(), "fdatasync");
    drop_caches();
    same(
        "with changes, read again",
        &in_pieces(&open, 1 << 20),
        &changed,
    );

    let mut options = OpenOptions::new();
    let options = options.read(true).write(true).custom_flags(O_DIRECT);
    let direct = must(options.open(at("d/big")), "O_DIRECT");
    must(direct.write_all_at(&numbers, 0), "a write past the cache");
    beside.has_numbers("d/big", COUNT);
    same(
        "after a write past the cache",
        &in_pieces(&open, 1 << 20),
        &numbers,
    );

    // Far behind the end.
    let holes = must(File::create_new(at("d/holes")), "create");
    must(holes.write_all_at(b"end", 5_000_000), "pwrite");
    must(holes.write_all_at(b"middle", 1_000_000), "pwrite");
    drop(holes);
    let sum = beside.order("tail -c 4000006 d/holes | tr -d '\\0'; stat -c %s d/holes");
    assert_eq!(sum, "middleend5000003\n");

    must(fs::copy(at("busybox"), at("d/busybox")), "a copy");
    let run = Command::new(at("d/busybox"))
        .args(["echo", "runs"])
        .output();
    assert_eq!(must(run, "a program written here").stdout, b"runs\n");
}

fn cut(beside: &mut Beside) {
    let file = must(File::create_new(at("d/cut")), "create");
    must(file.write_all_at(&[b'x'; 20_000], 0), "write");
    must(file.set_len(5000), "ftruncate");
    assert_eq!(must(file.metadata(), "fstat").len(), 5000);
    must(file.set_len(9000), "ftruncate");
    let mut whole = vec![b'x'; 5000];
    whole.resize(9000, 0);
    same("cut and longer again", &in_pieces(&file, 4000), &whole);
    must(file.write_all_at(b"y", 8999), "pwrite");
    whole[8999] = b'y';
    must(file.sync_all(), "fsync");
    drop_caches();
    same("cut, from the server", &in_pieces(&file, 4000), &whole);
    assert_eq!(beside.order("stat -c %s d/cut"), "9000\n");
    // Whoever has it open may, whatever its mode says since.
    as_user(1000, 100, || {
        let file = must(File::create_new(at("open/own")), "create");
        must(file.write_all_at(b"long", 0), "write");
        must(
            file.set_permissions(Permissions::from_mode(0o400)),
            "fchmod",
        );
        must(file.set_len(2), "ftruncate");
        must(file.write_all_at(b"ok", 0), "write");
    });
    assert_eq!(there(beside, "open/own"), "ok");
    must(fs::remove_file(at("open/own")), "unlink");
}

fn appended(beside: &mut Beside) {
    let mut options = OpenOptions::new();
    let options = options.append(true).create(true);
    let mut wanted = String::new();
    for turn in 0..10 {
        // Where the file ends for others is certain after they closed it.
        let mut file = must(options.open(at("d/log")), "O_APPEND");
        must(writeln!(file, "here {turn}"), "append");
        drop(file);
        beside.order(&format!("echo there {turn} >> d/log"));
        wanted += &format!("here {turn}\nthere {turn}\n");
    }
    assert_eq!(there(beside, "d/log"), wanted);
    assert_eq!(must(fs::read_to_string(at("d/log")), "log"), wanted);
    if is_epitaph() {
        // Linux takes the size that it knows, and writes over the others' lines.
        let mut file = must(options.open(at("d/log")), "O_APPEND");
        for turn in 0..10 {
            must(writeln!(file, "still here {turn}"), "append");
            must(file.sync_all(), "fsync");
            beside.order(&format!("echo still there {turn} >> d/log"));
            wanted += &format!("still here {turn}\nstill there {turn}\n");
        }
        assert_eq!(there(beside, "d/log"), wanted);
    }
}

/// A user may write to a file that it may not read.
fn only_written(beside: &mut Beside) {
    beside.order("seq 3000 > open/box; chown 1000:100 open/box; chmod 200 open/box");
    as_user(1000, 100, || {
        assert_eq!(error(File::open(at("open/box"))), EACCES);
        let file = OpenOptions::new().write(true).open(at("open/box"));
        let file = must(file, "to write only");
        must(file.write_all_at(b"NEW", 5000), "a part of a page");
        must(file.write_all_at(&[b'z'; 5000], 6000), "more than a page");
        must(file.sync_all(), "fsync");
    });
    let mut wanted = numbers(3000);
    wanted[5000..5003].copy_from_slice(b"NEW");
    wanted[6000..11000].fill(b'z');
    let is = there(beside, "open/box");
    same("a file that cannot be read", is.as_bytes(), &wanted);
    must(fs::remove_file(at("open/box")), "unlink");
}

fn mapped(beside: &mut Beside) {
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(at("d/map"));
    let file = must(file, "create");
    must(file.set_len(100_000), "ftruncate");
    let map = Mapped::new(&file, 100_000);
    map.put(4090, b"over the edge");
    map.put(99_990, b"the end");
    let mut text = [0; 13];
    must(file.read_exact_at(&mut text, 4090), "pread");
    assert_eq!(&text, b"over the edge");
    map.sync();
    let there = |beside: &mut Beside| beside.order("tr -d '\\0' < d/map; stat -c ' %s' d/map");
    assert_eq!(there(beside), "over the edgethe end 100000\n");
    // The same page again, which the server had already.
    map.put(4090, b"OVER");
    must(file.write_all_at(b"x", 50_000), "pwrite");
    must(file.sync_all(), "fsync");
    assert_eq!(there(beside), "OVER the edgexthe end 100000\n");
    drop((map, file));
}

fn named(beside: &mut Beside) {
    let list = |beside: &mut Beside, dir: &str| beside.order(&format!("ls -A {dir}"));
    must(fs::create_dir(at("d/in")), "mkdir");
    assert_eq!(error(fs::create_dir(at("d/in"))), EEXIST);
    must(fs::write(at("d/in/a"), "a"), "a");
    must(fs::write(at("d/in/b"), "b"), "b");
    must(fs::hard_link(at("d/in/a"), at("d/in/again")), "link");
    assert_eq!(must(fs::metadata(at("d/in/a")), "a").nlink(), 2);
    must(symlink("in/a", at("d/link")), "symlink");
    assert_eq!(must(fs::read(at("d/link")), "through a link"), b"a");
    assert_eq!(beside.order("readlink d/link"), "in/a\n");
    let fifo = format!("{}\0", at("d/in/pipe"));
    let args = [-100i64 as u64, fifo.as_ptr() as u64, 0o010600, 0];
    must(call(Sys::mknodat, args), "mknod");
    let pipe = must(fs::symlink_metadata(at("d/in/pipe")), "pipe");
    assert!(pipe.file_type().is_fifo());
    assert_eq!(list(beside, "d/in"), "a\nagain\nb\npipe\n");

    must(fs::rename(at("d/in/a"), at("d/in/c")), "rename");
    must(
        fs::rename(at("d/in/c"), at("d/in/b")),
        "rename over another",
    );
    assert_eq!(must(fs::read(at("d/in/b")), "b"), b"a");
    assert_eq!(error(fs::metadata(at("d/in/a"))), ENOENT);
    assert_eq!(error(fs::rename(at("d/in/a"), at("d/x"))), ENOENT);
    assert_eq!(error(fs::remove_dir(at("d/in"))), ENOTEMPTY);
    assert_eq!(error(fs::remove_file(at("d/in"))), EISDIR);
    must(
        fs::rename(at("d/in"), at("open/out")),
        "rename of a directory",
    );
    assert_eq!(must(fs::read(at("open/out/again")), "again"), b"a");
    let up = must(fs::metadata(at("open/out/..")), "..");
    assert_eq!(up.ino(), must(fs::metadata(at("open")), "open").ino());
    assert_eq!(list(beside, "open/out"), "again\nb\npipe\n");
    for name in ["again", "b", "pipe"] {
        must(fs::remove_file(at(&format!("open/out/{name}"))), name);
    }
    assert_eq!(entries(Path::new(&at("open/out"))), [""; 0]);
    must(fs::remove_dir(at("open/out")), "rmdir");
    assert_eq!(list(beside, "open"), "");
    // Many in one directory, and what others do to it is seen as well.
    must(fs::create_dir(at("d/many")), "mkdir");
    for number in 0..100 {
        must(File::create_new(at(&format!("d/many/{number}"))), "create");
    }
    beside.order("rm d/many/7; touch d/many/new");
    soon("a change of others", || {
        fs::metadata(at("d/many/new")).is_ok() && fs::metadata(at("d/many/7")).is_err()
    });
    assert_eq!(entries(Path::new(&at("d/many"))).len(), 100);

    // The protocol has no way to exchange two names.
    const RENAME_EXCHANGE: u64 = 2;
    let (one, two) = (format!("{}\0", at("d/link")), format!("{}\0", at("d/made")));
    let here = -100i64 as u64;
    let args = [
        here,
        one.as_ptr() as u64,
        here,
        two.as_ptr() as u64,
        RENAME_EXCHANGE,
    ];
    assert_eq!(call(Sys::renameat2, args), Err(EINVAL));
}

/// A file that has lost its name goes on for those who have it open.
fn still_open(beside: &mut Beside) {
    let open = |name: &str| {
        let file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(at(name));
        let file = must(file, name);
        must(file.write_all_at(name.as_bytes(), 0), name);
        file
    };
    let names = |beside: &mut Beside| beside.order("ls -A d | grep '^.nfs' | wc -l");
    let gone = open("d/gone");
    must(fs::remove_file(at("d/gone")), "unlink");
    assert_eq!(error(fs::metadata(at("d/gone"))), ENOENT);
    let over = open("d/over");
    must(fs::write(at("d/new"), "new"), "write");
    must(
        fs::rename(at("d/new"), at("d/over")),
        "rename over an open file",
    );
    assert_eq!(must(fs::read(at("d/over")), "read"), b"new");
    assert_eq!(names(beside).trim(), "2");
    drop_caches();
    for (file, name) in [(&gone, "d/gone"), (&over, "d/over")] {
        must(file.write_all_at(b"!", 20), "write");
        must(file.sync_all(), "fsync");
        drop_caches();
        let mut wanted = name.as_bytes().to_vec();
        wanted.resize(20, 0);
        wanted.push(b'!');
        same(name, &in_pieces(file, 100), &wanted);
    }
    drop((gone, over));
    soon("the end of the names of files that were open", || {
        names(beside).trim() == "0"
    });
}

/// What a watch hears of a file whose names go. One that is open gets another
/// name at the server in place of the last one here, so it has none less.
fn heard() {
    let events = Inotify::open();
    let make = |name: &str| must(File::create(at(name)), name);
    let remove = |name: &str| must(fs::remove_file(at(name)), name);
    let hears = |what: &str, lose: &dyn Fn(), file: Option<File>, wanted: &[&str]| {
        let watch = events.add(&at("d/file"), IN_ALL_EVENTS);
        lose();
        drop(file);
        let wanted: Vec<String> = wanted
            .iter()
            .map(|event| format!("file: {event}"))
            .collect();
        let heard = shown(&events.events(), &[(watch, "file")]);
        assert_eq!(heard, wanted.join("\n"), "{what}");
        // One that is over is there no more.
        let left = events.remove(watch).is_ok();
        assert_eq!(left, !heard.contains("IGNORED"), "{what}");
        events.events();
    };

    drop(make("d/file"));
    let wanted = ["ATTRIB", "DELETE_SELF", "IGNORED"];
    hears("not open", &|| remove("d/file"), None, &wanted);
    let over = || {
        make("d/other");
        must(fs::rename(at("d/other"), at("d/file")), "rename");
    };
    make("d/file");
    hears("not open, by another one", &over, None, &wanted);
    let file = make("d/file");
    let wanted = ["ATTRIB", "CLOSE_WRITE"];
    hears("open, by another one", &over, Some(file), &wanted);
    let file = make("d/file");
    hears("open", &|| remove("d/file"), Some(file), &["CLOSE_WRITE"]);
    // Of two names one gets another one in its place, and one just goes.
    for names in [["d/file", "d/second"], ["d/second", "d/file"]] {
        let file = make("d/file");
        must(fs::hard_link(at("d/file"), at("d/second")), "link");
        let lose = || names.iter().for_each(|name| remove(name));
        hears(
            &names.join(", "),
            &lose,
            Some(file),
            &["ATTRIB", "CLOSE_WRITE"],
        );
    }
}

fn attributes(beside: &mut Beside) {
    let name = at("d/set");
    must(fs::write(&name, "set"), "write");
    let stat = |beside: &mut Beside, what: &str| beside.order(&format!("stat -c '{what}' d/set"));
    must(
        fs::set_permissions(&name, Permissions::from_mode(0o751)),
        "chmod",
    );
    assert_eq!(must(fs::metadata(&name), "stat").mode() & 0o7777, 0o751);
    must(chown(&name, Some(1000), Some(100)), "chown");
    assert_eq!(stat(beside, "%a %u %g"), "751 1000 100\n");
    let file = must(File::options().write(true).open(&name), "open");
    let then = SystemTime::UNIX_EPOCH + Duration::new(1_000_000_000, 123_456_789);
    // What was written before does not move the time that was set.
    must(file.write_all_at(b"SET", 0), "write");
    must(file.set_modified(then), "futimens");
    drop(file);
    let is = must(fs::metadata(&name), "stat");
    assert_eq!((is.mtime(), is.mtime_nsec()), (1_000_000_000, 123_456_789));
    assert_eq!(stat(beside, "%Y"), "1000000000\n");
    as_user(2000, 200, || {
        let mode = Permissions::from_mode(0o777);
        assert_eq!(error(fs::set_permissions(&name, mode)), EPERM);
        assert_eq!(error(fs::remove_file(&name)), EACCES);
    });
    let before = must(fs::metadata(&name), "stat").modified();
    must(fs::write(&name, "again"), "write");
    let after = must(fs::metadata(&name), "stat").modified();
    assert!(must(after, "mtime") > must(before, "mtime"));
}

/// Whoever opens a file finds what was in it when others closed it.
fn by_turns(beside: &mut Beside) {
    for turn in 0..20 {
        let own = format!("here {turn:02}\n");
        must(fs::write(at("d/turn"), &own), "write");
        assert_eq!(there(beside, "d/turn"), own);
        beside.order(&format!("echo there {turn:02} > d/turn"));
        let text = must(fs::read_to_string(at("d/turn")), "read");
        assert_eq!(text, format!("there {turn:02}\n"));
    }
}

fn by_many(beside: &mut Beside) {
    const COUNT: usize = 200_000;
    let numbers = numbers(COUNT);
    let file = must(File::create_new(at("d/shared")), "create");
    thread::scope(|scope| {
        for (part, piece) in numbers.chunks(numbers.len() / 6).enumerate() {
            let (file, start) = (&file, part * (numbers.len() / 6));
            scope.spawn(move || {
                for (turn, few) in piece.chunks(5003).enumerate() {
                    must(
                        file.write_all_at(few, (start + turn * 5003) as u64),
                        "pwrite",
                    );
                }
                must(file.sync_all(), "fsync");
                let own = at(&format!("d/own_{part}"));
                must(fs::write(&own, piece), "write");
                same("an own file", &must(fs::read(&own), "read"), piece);
            });
        }
    });
    drop(file);
    beside.has_numbers("d/shared", COUNT);
    beside.order("cat d/own_0 d/own_1 d/own_2 d/own_3 d/own_4 d/own_5 d/own_6 > d/all");
    beside.has_numbers("d/all", COUNT);
}

/// A program hears that the disk of the server is full, at the latest when it
/// asks for its data to be safe.
fn full(beside: &mut Beside) {
    beside.order(&format!("mount -o remount,size=1m \"$PWD/{BELOW}\""));
    let file = must(File::create(at(&format!("{BELOW}/full"))), "create");
    let mut all = Ok(());
    for piece in 0..64 {
        all = all.and(file.write_all_at(&[1; 1 << 16], piece << 16));
    }
    let saved = file.sync_all();
    assert_eq!(error(all.and(saved)), ENOSPC);
    // It is told once.
    must(file.set_len(0), "ftruncate");
    must(file.write_all_at(b"fits", 0), "write");
    must(file.sync_all(), "fsync");
    drop(file);
    assert_eq!(there(beside, &format!("{BELOW}/full")), "fits");
    must(fs::remove_file(at(&format!("{BELOW}/full"))), "unlink");
}

/// What is written while the server is away gets there once it is back.
fn restarted(beside: &mut Beside) {
    const COUNT: usize = 400_000;
    let writer = thread::spawn(|| {
        let numbers = numbers(COUNT);
        let file = must(File::create_new(at("d/late")), "create");
        for (turn, piece) in numbers.chunks(1 << 16).enumerate() {
            must(file.write_all_at(piece, (turn << 16) as u64), "pwrite");
            thread::sleep(Duration::from_millis(10));
        }
        must(file.sync_all(), "fsync");
        must(fs::rename(at("d/late"), at("d/later")), "rename");
    });
    thread::sleep(Duration::from_millis(150));
    beside.order("stop");
    thread::sleep(Duration::from_millis(500));
    assert!(!writer.is_finished(), "a file was saved without a server");
    beside.order("start");
    if writer.join().is_err() {
        fail("the writer failed");
    }
    beside.has_numbers("d/later", COUNT);
}

/// Unmounting waits for what a mapping changed after its file was closed.
fn saved_at_the_end(beside: &mut Beside, options: &str) {
    mount(options);
    let file = File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .open(at("last"));
    let file = must(file, "create");
    must(file.set_len(4096), "ftruncate");
    let map = Mapped::new(&file, 4096);
    drop(file);
    map.put(0, b"last words");
    drop(map);
    must(umount(AT, 0), "umount");
    let there = beside.order("tr -d '\\0' < last");
    beside.order("rm last");
    // On Linux the server never hears of the change, nor of the end of the
    // opening.
    if is_epitaph() {
        assert_eq!(there, "last words");
        // Nobody waits for the server to hear of that.
        soon("the end of the opening", || {
            beside.order("opened").is_empty()
        });
    }
}

fn remounted(options: &str) {
    mount(options);
    must(fs::write(at("x"), "x"), "write");
    let again = |flags| must(try_mount("/", options, MS_REMOUNT | flags), "remount");
    again(MS_RDONLY);
    assert_eq!(error(fs::write(at("x"), "y")), EROFS);
    assert_eq!(error(fs::remove_file(at("x"))), EROFS);
    again(0);
    must(fs::remove_file(at("x")), "unlink");
    must(umount(AT, 0), "umount");
}
