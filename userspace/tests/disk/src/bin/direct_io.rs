//! `O_DIRECT` on the ext4 root: reads and writes of whole sectors go
//! between the disk and the caller's memory, agree with the page cache both
//! ways, and fail with `EINVAL` when the buffer, the offset or the length
//! is not aligned to the disk's sector, its logical block. Appends through several `O_APPEND`
//! descriptors at once all land. The files stay under
//! `/written/direct` with a manifest xtask checks on the host.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};

use cases::fail;
use disk::device::{self, Aligned, O_DIRECT};
use disk::is_on_cairn;
use disk::written::{finish, must, write_new, Model, Rng, PAGE};

const ROOT: &str = "/written/direct";
const EINVAL: i32 = 22;
/// The sectors each thread appends.
const APPENDS: usize = 64;

fn open_direct(path: &str) -> File {
    must(
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .custom_flags(O_DIRECT)
            .open(path),
        &format!("opening {path} with O_DIRECT"),
    )
}

fn einval(result: io::Result<usize>, what: &str) {
    match result {
        Err(err) if err.raw_os_error() == Some(EINVAL) => {}
        other => fail(format!("{what}: {other:?}, EINVAL expected")),
    }
}

fn patch(model: &mut Model, path: &str, at: usize, bytes: &[u8]) {
    let data = model.get_mut(path).expect("modelled file");
    if data.len() < at + bytes.len() {
        data.resize(at + bytes.len(), 0);
    }
    data[at..at + bytes.len()].copy_from_slice(bytes);
}

fn same(path: &str, got: &[u8], want: &[u8], when: &str) {
    if got != want {
        let at = got.iter().zip(want).position(|(a, b)| a != b);
        fail(format!(
            "{path} {when}: {} bytes, {} expected, first difference at {at:?}",
            got.len(),
            want.len()
        ));
    }
}

/// A buffer, an offset or a length off the sector fails the whole call;
/// one on the sector but not on the page works.
fn misaligned(model: &mut Model, rng: &mut Rng, sector: usize) {
    let path = format!("{ROOT}/misaligned");
    write_new(model, path.clone(), rng.bytes(4 * PAGE));
    let file = open_direct(&path);
    let mut buf = Aligned::new(2 * PAGE);
    einval(
        file.read_at(&mut buf[1..=PAGE], 0),
        "a read into memory off the sector",
    );
    einval(
        file.read_at(&mut buf[..PAGE], 1),
        "a read at an offset off the sector",
    );
    einval(
        file.read_at(&mut buf[..100], 0),
        "a read of a length off the sector",
    );
    einval(
        file.read_at(&mut buf[..PAGE], sector as u64 / 2),
        "a read half a sector in",
    );
    let bytes = Aligned::from(&rng.bytes(2 * PAGE));
    einval(
        file.write_at(&bytes[1..=PAGE], 0),
        "a write from memory off the sector",
    );
    einval(
        file.write_at(&bytes[..PAGE], sector as u64 / 2),
        "a write at an offset off the sector",
    );
    // Linux may write the mapped blocks before the last sector of such a
    // call and then fail it, so these are the file's own bytes.
    let own = Aligned::from(&model[&path][..PAGE + 1]);
    einval(
        file.write_at(&own[..PAGE + 1], 0),
        "a write of a length off the sector",
    );
    same(
        &path,
        &must(fs::read(&path), "reading back"),
        &model[&path],
        "after the misaligned writes",
    );

    must(
        file.write_all_at(&bytes[..sector], 3 * sector as u64),
        "a write of one sector",
    );
    patch(model, &path, 3 * sector, &bytes[..sector]);
    must(
        file.read_exact_at(&mut buf[..2 * sector], sector as u64),
        "a read of two sectors",
    );
    same(
        &path,
        &buf[..2 * sector],
        &model[&path][sector..3 * sector],
        "read by the sector",
    );
}

/// Data a buffered write left in the cache reaches a direct read, and a
/// direct write replaces what a buffered read cached.
fn coherent(model: &mut Model, rng: &mut Rng) {
    let path = format!("{ROOT}/coherent");
    write_new(model, path.clone(), rng.bytes(8 * PAGE));
    let file = open_direct(&path);
    let mut buf = Aligned::new(8 * PAGE);
    must(
        file.read_exact_at(&mut buf, 0),
        "a direct read of dirty pages",
    );
    same(
        &path,
        &buf,
        &model[&path],
        "read directly after a buffered write",
    );

    let plain = must(File::open(&path), "opening without O_DIRECT");
    let mut cached = vec![0u8; 8 * PAGE];
    must(plain.read_exact_at(&mut cached, 0), "a buffered read");
    let bytes = Aligned::from(&rng.bytes(2 * PAGE));
    must(
        file.write_all_at(&bytes, 3 * PAGE as u64),
        "a direct overwrite",
    );
    patch(model, &path, 3 * PAGE, &bytes);
    // Past the end, with a hole before it.
    must(
        file.write_all_at(&bytes[..PAGE], 12 * PAGE as u64),
        "a direct write past the end",
    );
    patch(model, &path, 12 * PAGE, &bytes[..PAGE]);
    let mut back = vec![0u8; 13 * PAGE];
    must(
        plain.read_exact_at(&mut back, 0),
        "a buffered read after direct writes",
    );
    same(
        &path,
        &back,
        &model[&path],
        "read through the cache after direct writes",
    );

    // A direct write over a page a buffered write dirtied wins.
    let plain = must(
        OpenOptions::new().write(true).open(&path),
        "opening to write",
    );
    must(
        plain.write_all_at(b"buffered", 5 * PAGE as u64 + 5),
        "a buffered write",
    );
    patch(model, &path, 5 * PAGE + 5, b"buffered");
    let bytes = Aligned::from(&rng.bytes(PAGE));
    must(
        file.write_all_at(&bytes, 5 * PAGE as u64),
        "a direct write over a dirty page",
    );
    patch(model, &path, 5 * PAGE, &bytes);
    let mut buf = Aligned::new(13 * PAGE);
    must(
        file.read_exact_at(&mut buf, 0),
        "a direct read of the whole file",
    );
    same(&path, &buf, &model[&path], "read directly at the end");
}

/// A direct write is on the disk when it returns, and a direct read comes
/// from it, as the disk's request counters show. On Cairn what the page cache
/// has comes from there.
fn reaches_disk(model: &mut Model, rng: &mut Rng) {
    let path = format!("{ROOT}/counted");
    let file = open_direct(&path);
    let disk = device::of(ROOT);
    let len = 16 * PAGE;
    let sectors = len as u64 / 512;
    let bytes = Aligned::from(&rng.bytes(len));
    let before = device::counters(disk);
    must(file.write_all_at(&bytes, 0), "a direct write");
    let after = device::counters(disk);
    if after.write_sectors - before.write_sectors < sectors {
        fail(format!(
            "a direct write of {sectors} sectors sent {} to the disk",
            after.write_sectors - before.write_sectors
        ));
    }
    let mut buf = Aligned::new(len);
    let before = device::counters(disk);
    must(file.read_exact_at(&mut buf, 0), "a direct read");
    let after = device::counters(disk);
    if after.read_sectors - before.read_sectors < sectors && !is_on_cairn() {
        fail(format!(
            "a direct read of {sectors} sectors read {} from the disk",
            after.read_sectors - before.read_sectors
        ));
    }
    same(&path, &buf, &bytes, "read directly");
    model.insert(path, bytes.to_vec());
}

/// Threads append sectors at once, each through its own descriptor: no
/// append lands on another.
fn appends(model: &mut Model, sector: usize) {
    let path = format!("{ROOT}/appended");
    must(File::create(&path), "creating the file to append to");
    let append = |byte: u8| {
        let mut file = must(
            OpenOptions::new()
                .append(true)
                .custom_flags(O_DIRECT)
                .open(&path),
            "opening to append with O_DIRECT",
        );
        let bytes = Aligned::from(&vec![byte; sector]);
        for _ in 0..APPENDS {
            must(file.write_all(&bytes), "a direct append");
        }
    };
    let threads = b'a'..=b'h';
    std::thread::scope(|scope| {
        for byte in threads.clone() {
            scope.spawn(move || append(byte));
        }
    });
    let data = must(fs::read(&path), "reading the appended file");
    for byte in threads {
        let found = data
            .chunks(sector)
            .filter(|sector| sector.iter().all(|&b| b == byte))
            .count();
        if found != APPENDS {
            fail(format!(
                "{found} of the {APPENDS} sectors thread {} appended are there",
                byte as char
            ));
        }
    }
    model.insert(path, data);
}

fn main() {
    let mut rng = Rng(0x6469_7265_6374);
    let mut model = Model::new();
    must(fs::create_dir_all(ROOT), "creating /written/direct");
    let sector = device::logical_block();
    misaligned(&mut model, &mut rng, sector);
    coherent(&mut model, &mut rng);
    reaches_disk(&mut model, &mut rng);
    appends(&mut model, sector);
    finish(&model, ROOT);
}
