//! Overlays of directories on ext4, and `O_DIRECT` through one.

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{FileExt, OpenOptionsExt};

use cases::overlays::{expect, must, Layers};
use disk::device::{Aligned, O_DIRECT};

const PAGE: usize = 4096;
const EINVAL: i32 = 22;

/// What goes past the page cache goes to the real file: that of the lower
/// layer until somebody opens it for writing, then the copy, also for who
/// has it open since before.
fn direct() {
    let layers = Layers::new("/overlay_direct");
    let low = layers.at("low1/file");
    must(fs::write(&low, vec![1; 16 * PAGE]), "a file");
    layers.mount("");
    let merged = layers.at("merged/file");
    let open = |writes: bool| {
        let mut options = OpenOptions::new();
        options.read(true).write(writes).custom_flags(O_DIRECT);
        must(options.open(&merged), "an open with O_DIRECT")
    };
    let mut page = Aligned::new(PAGE);
    let before = open(false);
    expect(must(before.read_at(&mut page, 0), "a read"), PAGE, "a read");
    expect(
        page.iter().all(|&byte| byte == 1),
        true,
        "the lower file's bytes",
    );
    let crooked = before.read_at(&mut page, 100);
    expect(
        crooked.err().and_then(|err| err.raw_os_error()),
        Some(EINVAL),
        "a crooked read",
    );

    let file = open(true);
    page.fill(2);
    expect(
        must(file.write_at(&page, PAGE as u64), "a write"),
        PAGE,
        "a write",
    );
    let want = [vec![1; PAGE], vec![2; PAGE], vec![1; 14 * PAGE]].concat();
    expect(
        must(fs::read(&merged), "a read") == want,
        true,
        "the overlay's file",
    );
    let upper = must(fs::read(layers.at("upper/file")), "the copy");
    expect(upper == want, true, "the copy");
    expect(
        must(fs::read(&low), "a read") == vec![1; 16 * PAGE],
        true,
        "the lower file",
    );

    // The page cache and the disk agree on the copy.
    must(
        fs::write(&merged, vec![3; 2 * PAGE]),
        "a write through the cache",
    );
    expect(
        must(file.read_at(&mut page, 0), "a read"),
        PAGE,
        "a read of the copy",
    );
    expect(page.iter().all(|&byte| byte == 3), true, "the copy's bytes");
    expect(
        must(before.read_at(&mut page, 0), "a read"),
        PAGE,
        "a read by the older one",
    );
    expect(
        page.iter().all(|&byte| byte == 3),
        true,
        "the copy's bytes again",
    );
    drop((before, file));
    layers.unmount();
    must(fs::remove_dir_all("/overlay_direct"), "the end");
}

fn main() {
    cases::overlays::check("");
    direct();
}
