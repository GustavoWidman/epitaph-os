//! Overlays on a directory that a server has, for programs that use one under a
//! kernel after another.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::FileExt;
use std::path::Path;

use cases::identity::{expect, must};
use cases::locks::{flock, LOCK_EX, LOCK_NB};
use cases::namespaces::{unshare, CLONE_NEWNS, MS_PRIVATE, MS_REC};
use cases::nfs_use::{same, Mapped};
use cases::raw::EAGAIN;

use crate::stay::{self, make, mount};

/// Where an overlay is, and its other layers.
const MERGED: &str = "/tmp/merged";
const ABOVE: &str = "/tmp/above";
const PAGE: usize = 4096;

/// What an overlay has below: the files `copied_0` and so on, one more than
/// there are kernels, and `gone`, all with the same text, and the directory
/// `many` with `file_0` and so on.
pub struct Below {
    pub directory: String,
    pub text: Vec<u8>,
    /// How many files are in `many`.
    pub names: usize,
    pub kernels: u32,
}

/// Where the file `name` of an overlay is.
pub fn path(name: &str) -> String {
    format!("{MERGED}/{name}")
}

/// Has an overlay on `below`, which only this process sees. Changes go to a
/// directory `name` in memory.
pub fn merge(below: &Below, name: &str) {
    must(unshare(CLONE_NEWNS), "unshare");
    mount("none", "/", "", MS_REC | MS_PRIVATE, "");
    let above = format!("{ABOVE}/{name}");
    for path in [&format!("{above}/upper"), &format!("{above}/work"), MERGED] {
        make(path);
    }
    let lower = &below.directory;
    let options = format!("lowerdir={lower},upperdir={above}/upper,workdir={above}/work");
    mount("overlay", MERGED, "overlay", 0, &options);
}

fn open(name: &str) -> File {
    must(File::open(path(name)), name)
}

fn copied(number: u32) -> String {
    format!("copied_{number}")
}

/// Has files of an overlay open and mapped whose data the server has. Under each
/// kernel one of them is copied, which its descriptor from before then reads,
/// but does not map, and names are asked for that nobody had. One lost its name
/// in the overlay, a directory is half read, and a lock stays.
pub fn uses(below: Below) -> impl FnMut() {
    merge(&below, "uses");
    let Below {
        text,
        names: count,
        kernels,
        ..
    } = below;
    let begin = |number| {
        let file = open(&copied(number));
        let mapped = Mapped::to_read(&file, text.len());
        (file, mapped)
    };
    let files: Vec<_> = (0..=kernels).map(begin).collect();
    let gone = open("gone");
    must(fs::remove_file(path("gone")), "a file of the overlay");
    let last = &files[kernels as usize].0;
    expect(flock(last, LOCK_EX | LOCK_NB), 0, "flock");
    let directory = open("many");
    let mut names = BTreeSet::new();
    let mut turn = 0;
    move || {
        let page = |at: usize| &text[at * PAGE..][..PAGE];
        // Another one under each kernel.
        let place = 3 + 5 * turn as usize;
        let mut is = [0; PAGE];
        must(gone.read_exact_at(&mut is, (place * PAGE) as u64), "read");
        same("a file without a name", &is, page(place));
        expect(Path::new(&path("gone")).exists(), false, "its name");

        // It looks more often than there are kernels.
        let own = path(&copied(turn.min(kernels)));
        let writer = OpenOptions::new().write(true).open(&own);
        must(must(writer, &own).write_all_at(b"copied", 0), &own);
        for (number, (file, mapped)) in (0..).zip(&files) {
            let mut is = [0; 6];
            must(file.read_exact_at(&mut is, 0), "read");
            let wanted = if number <= turn {
                b"copied"
            } else {
                &text[..6]
            };
            same("the start of a file", &is, wanted);
            mapped.get(0, &mut is);
            same("what it maps", &is, &text[..6]);
            let mut is = [0; PAGE];
            must(file.read_exact_at(&mut is, (place * PAGE) as u64), "read");
            same("the rest of a file", &is, page(place));
            mapped.get((place + 1) * PAGE, &mut is);
            same("the rest of what it maps", &is, page(place + 1));
        }
        let name = format!("many/file_{turn}");
        expect(Path::new(&path(&name)).exists(), true, "a name");
        let another = open(&copied(kernels));
        expect(flock(&another, LOCK_EX | LOCK_NB), EAGAIN, "flock");

        turn += 1;
        let mut left = if turn > kernels { usize::MAX } else { 1 };
        while left != 0 {
            let more = stay::entries(&directory, 1024);
            left = if more.is_empty() { 0 } else { left - 1 };
            for name in more {
                expect(names.insert(name.clone()), true, &name);
            }
        }
        if turn > kernels {
            expect(names.len(), count + 2, "how many names there were");
        }
    }
}
