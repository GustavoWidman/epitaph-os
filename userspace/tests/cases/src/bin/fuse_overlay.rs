//! An overlay above a filesystem that a program serves: it shows what the
//! server says by now, and the server hears of who mounted the overlay and
//! not of who uses it.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use cases::identity::{become_user, expect, isolated, GROUP, USER};
use cases::memory::{Region, MAP_PRIVATE, PAGE, PROT_READ};
use cases::namespaces::{inside, must, umount};
use cases::overlays;
use cases::served::{honest, Server, Setup, S_IFREG};
use fuse::proto::Opcode;

const HERE: &str = "/tmp/fuse_overlay";
const DIRS: &str = "/tmp/fuse_overlay_dirs";

/// Mounts an overlay above the directory `lower` on the new directory `name`.
fn cover(lower: &str, name: &str) -> String {
    let dir = |part: &str| {
        let path = format!("{DIRS}/{name}{part}");
        must(fs::create_dir_all(&path), &path);
        path
    };
    let (on, upper, work) = (dir(""), dir(".upper"), dir(".work"));
    let options = format!("lowerdir={lower},upperdir={upper},workdir={work}");
    must(overlays::mount(&on, &options), "an overlay");
    on
}

/// A file that the server makes longer is longer in the overlay too.
fn grows() {
    let setup = Setup {
        entry_valid: 600,
        ..Setup::default()
    };
    let server = Server::start(HERE, setup, honest());
    server.tree().put("file", S_IFREG | 0o644, b"one");
    let all = cover(HERE, "all");
    let path = format!("{all}/file");
    let mut file = must(File::open(&path), "open");
    let len = |file: &File| must(file.metadata(), "fstat").len();
    expect(len(&file), 3, "the size at first");
    server.tree().at("file").data = b"one two".to_vec();
    expect(len(&file), 7, "fstat of an open file");
    server.tree().at("file").data = b"one two three".to_vec();
    expect(must(fs::metadata(&path), "stat").len(), 13, "stat");
    server.tree().at("file").data = b"one two three four".to_vec();
    expect(must(file.seek(SeekFrom::End(0)), "lseek"), 18, "SEEK_END");
    drop(file);
    must(umount(&all, 0), "umount");
    server.end();
}

/// The server of a filesystem that is for its user alone lets everyone in who
/// comes through an overlay of that user, or one above that.
fn for_the_mounter() {
    let server = Server::start(HERE, Setup::default(), honest());
    server.tree().put("file", S_IFREG | 0o644, &[7; 3 * PAGE]);
    server.tree().put("mapped", S_IFREG | 0o644, &[8; PAGE]);
    let all = cover(HERE, "all");
    let above = cover(&all, "above");
    server.forget_calls();
    for on in [&all, &above] {
        isolated(|| {
            become_user(USER, GROUP, &[]);
            let refused = fs::metadata(format!("{HERE}/file")).is_err();
            expect(refused, true, "stat past the overlay");
            must(fs::metadata(format!("{on}/file")), "stat");
            expect(must(fs::read_dir(on), "a listing").count(), 2, "names");
            let mut bytes = Vec::new();
            let mut file = must(File::open(format!("{on}/file")), "open");
            must(file.read_to_end(&mut bytes), "a read");
            expect(bytes, vec![7; 3 * PAGE], "the contents");
        });
        // Linux checks a name that it knows for who comes by.
        for op in [Opcode::Open, Opcode::Read, Opcode::Readdir] {
            for call in server.calls(op) {
                let who = (call.header.uid, call.header.gid);
                expect(who, (0, 0), &format!("who asks for {op:?}"));
            }
        }
    }
    expect(server.count(Opcode::Read) > 0, true, "reads");
    // Whoever touches a page of a mapping does not open the file.
    isolated(|| {
        become_user(USER, GROUP, &[]);
        let file = must(File::open(format!("{all}/mapped")), "open");
        let map = Region::map(1, PROT_READ, MAP_PRIVATE, file.as_raw_fd());
        expect(must(map, "mmap").get(0), 8, "a mapped page");
    });
    for call in server.calls(Opcode::Open) {
        expect(call.header.uid, 0, "who opens a mapped file");
    }
    must(umount(&above, 0), "umount");
    must(umount(&all, 0), "umount");
    server.end();
}

/// The server hears of one opening for each of the overlay, however often that
/// is read or mapped, and of its end. A reader goes on with the copy once a
/// writer had the file copied.
fn opens_once() {
    let server = Server::start(HERE, Setup::default(), honest());
    server.tree().put("file", S_IFREG | 0o644, &[7; 2 * PAGE]);
    let all = cover(HERE, "once");
    let path = format!("{all}/file");
    server.forget_calls();
    let mut byte = [0];
    let reader = must(File::open(&path), "open");
    for at in [0, PAGE as u64, 1] {
        must(reader.read_exact_at(&mut byte, at), "a read");
        expect(byte, [7], "a byte");
    }
    let map = Region::map(2, PROT_READ, MAP_PRIVATE, reader.as_raw_fd());
    let map = must(map, "mmap");
    expect(map.get(1), 7, "a mapped page");
    expect(server.count(Opcode::Open), 1, "openings");
    expect(server.count(Opcode::Release), 0, "closings");

    let writer = must(File::options().write(true).open(&path), "open to write");
    must(writer.write_all_at(&[8], 0), "a write");
    must(reader.read_exact_at(&mut byte, 0), "a read of the copy");
    expect(byte, [8], "a byte of the copy");
    let opened = server.count(Opcode::Open);
    drop((map, reader, writer));
    server.wait_for(Opcode::Release, opened);
    must(umount(&all, 0), "umount");
    server.end();
}

fn main() {
    inside(0, || {
        grows();
        opens_once();
        for_the_mounter();
        must(fs::remove_dir_all(DIRS), DIRS);
    });
}
