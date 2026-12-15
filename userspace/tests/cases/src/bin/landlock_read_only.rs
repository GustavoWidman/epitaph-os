//! Landlock: a filesystem that is mounted to read says so before the limits
//! of the program do.

use std::fs;

use cases::identity::{expect, must};
use cases::landlock::{errno, limited, link, path, rename, tree, write, Rules, EVERY};
use cases::namespaces::{mount, umount};
use cases::raw::EROFS;

const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;

fn main() {
    tree(&["m/"]);
    let place = path("m");
    must(mount("tmpfs", &place, "tmpfs", 0), "mount");
    must(errno(fs::write(path("m/file"), "some text")), "a file");
    let flags = MS_REMOUNT | MS_RDONLY;
    must(mount("tmpfs", &place, "tmpfs", flags), "remount");
    limited("a read-only filesystem", || {
        Rules::files(EVERY).enforce();
        expect(write("m/file"), Err(EROFS), "write a file");
        let removed = errno(fs::remove_file(path("m/file")));
        expect(removed, Err(EROFS), "remove a file");
        expect(rename("m/file", "m/other"), Err(EROFS), "rename a file");
        expect(link("m/file", "m/other"), Err(EROFS), "link a file");
        let made = errno(fs::write(path("m/new"), ""));
        expect(made, Err(EROFS), "make a file");
        let made = errno(fs::create_dir(path("m/new")));
        expect(made, Err(EROFS), "make a directory");
    });
    must(umount(&place, 0), "unmount");
}
