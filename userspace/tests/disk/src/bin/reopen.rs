//! `open_by_handle_at` on the root: a file and a directory opened by
//! their handles, whatever they are called by then, and handles of files that
//! are gone or never were.

use std::fs::{self, File};
use std::io::Read;

use cases::handles::{path_of, Handle};
use cases::identity::{expect, must};
use cases::raw::ESTALE;
use disk::is_on_cairn;

const DIR: &str = "/file_handles";

fn main() {
    let _ = fs::remove_dir_all(DIR);
    must(fs::create_dir_all(format!("{DIR}/one/two")), "mkdir");
    must(fs::write(format!("{DIR}/one/file"), "found"), "write");
    let root = must(File::open("/"), "open /");
    let handle = |path: &str| must(Handle::of(&format!("{DIR}/{path}"), 0), "a handle").0;
    let (file, dir) = (handle("one/file"), handle("one/two"));
    must(
        fs::rename(format!("{DIR}/one"), format!("{DIR}/three")),
        "rename",
    );

    let mut text = String::new();
    let mut held = must(file.open(&root), "a file");
    must(held.read_to_string(&mut text), "read");
    expect(text.as_str(), "found", "its contents");
    let path = path_of(&must(dir.open(&root), "a directory"));
    expect(path, format!("{DIR}/three/two"), "its path");
    let top = must(Handle::of("/", 0), "the root's handle").0;
    expect(
        path_of(&must(top.open(&root), "the root")),
        "/".into(),
        "the root",
    );

    let mut older = file;
    older.bytes[4] ^= 1;
    expect(older.open(&root).err(), Some(ESTALE), "another generation");
    // Only ext4 has inodes of its own, such as the journal.
    if !is_on_cairn() {
        let mut journal = file;
        journal.bytes[..8].copy_from_slice(&8u64.to_ne_bytes());
        expect(
            journal.open(&root).err(),
            Some(ESTALE),
            "an inode of the filesystem's own",
        );
    }
    let mut beyond = file;
    beyond.bytes[..4].copy_from_slice(&u32::MAX.to_ne_bytes());
    expect(
        beyond.open(&root).err(),
        Some(ESTALE),
        "an inode there is not",
    );
    must(fs::remove_dir_all(DIR), "remove");
    let again = file.open(&root).map(|_| ());
    expect(again, Ok(()), "a file that only a descriptor holds");
    drop(held);
    expect(file.open(&root).err(), Some(ESTALE), "a file that is gone");
    expect(
        dir.open(&root).err(),
        Some(ESTALE),
        "a directory that is gone",
    );
}
