//! Thousands of files in nested directories on the ext4 root, then renames
//! (plain, over a file, of a directory, `RENAME_NOREPLACE` and
//! `RENAME_EXCHANGE`), hard links, removals and truncates that shrink and
//! grow files. Everything reads back as a model of it says, from the page
//! cache and again after the cache is dropped, and stays under
//! `/written/tree` with a manifest xtask checks on the host.

use std::ffi::{c_int, c_long, CString};
use std::fs::{self, OpenOptions};
use std::io;

use cases::fail;
use disk::written::{finish, must, set_len, write_at, write_new, Model, Rng, PAGE};

const ROOT: &str = "/written/tree";
const DIRS: usize = 8;
const SUBDIRS: usize = 8;
const FILES: usize = 25;
const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;
const AT_FDCWD: c_int = -100;
const EEXIST: i32 = 17;
#[cfg(target_arch = "x86_64")]
const SYS_RENAMEAT2: c_long = 316;
#[cfg(target_arch = "aarch64")]
const SYS_RENAMEAT2: c_long = 276;

extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
}

fn c(text: &str) -> CString {
    CString::new(text).expect("no NUL")
}

fn renameat2(from: &str, to: &str, flags: u32) -> io::Result<()> {
    let (from, to) = (c(from), c(to));
    // SAFETY: both paths are NUL-terminated strings that outlive the call.
    let ret = unsafe {
        syscall(
            SYS_RENAMEAT2,
            AT_FDCWD as c_long,
            from.as_ptr(),
            AT_FDCWD as c_long,
            to.as_ptr(),
            flags as c_long,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn tree(model: &mut Model, rng: &mut Rng) {
    for d in 0..DIRS {
        for s in 0..SUBDIRS {
            let dir = format!("{ROOT}/d{d}/s{s}");
            must(fs::create_dir_all(&dir), &format!("creating {dir}"));
            for f in 0..FILES {
                // Sizes that stay inline, fill part of a block, and span
                // several blocks.
                let len = match rng.below(4) {
                    0 => rng.below(60),
                    1 => rng.below(PAGE),
                    _ => rng.below(5 * PAGE),
                };
                write_new(model, format!("{dir}/f{f}"), rng.bytes(len));
            }
        }
    }
}

fn renames_and_links(model: &mut Model) {
    let moved = format!("{ROOT}/moved");
    let links = format!("{ROOT}/links");
    must(fs::create_dir(&moved), "creating the moved directory");
    must(fs::create_dir(&links), "creating the links directory");
    for d in 0..DIRS {
        for f in 0..FILES / 3 {
            let from = format!("{ROOT}/d{d}/s0/f{f}");
            let to = format!("{moved}/d{d}-f{f}");
            must(fs::rename(&from, &to), &format!("renaming {from}"));
            let data = model.remove(&from).expect("modelled file");
            model.insert(to, data);
        }
        // Over an existing file, whose data goes.
        let from = format!("{ROOT}/d{d}/s1/f0");
        let to = format!("{ROOT}/d{d}/s1/f1");
        must(
            fs::rename(&from, &to),
            &format!("renaming {from} over {to}"),
        );
        let data = model.remove(&from).expect("modelled file");
        model.insert(to, data);
        // A directory to another parent.
        let from = format!("{ROOT}/d{d}/s7");
        let to = format!("{moved}/s7-of-d{d}");
        must(fs::rename(&from, &to), &format!("renaming {from}"));
        let prefix = format!("{from}/");
        let inside: Vec<String> = model
            .keys()
            .filter(|path| path.starts_with(&prefix))
            .cloned()
            .collect();
        for path in inside {
            let data = model.remove(&path).expect("modelled file");
            model.insert(format!("{to}/{}", &path[prefix.len()..]), data);
        }
        // Hard links, then the first name goes.
        for f in 2..6 {
            let from = format!("{ROOT}/d{d}/s2/f{f}");
            let to = format!("{links}/d{d}-f{f}");
            must(fs::hard_link(&from, &to), &format!("linking {from}"));
            let data = model[&from].clone();
            model.insert(to, data);
        }
        let gone = format!("{ROOT}/d{d}/s2/f2");
        must(fs::remove_file(&gone), &format!("removing {gone}"));
        model.remove(&gone);
    }

    let a = format!("{ROOT}/d0/s3/f0");
    let b = format!("{ROOT}/d1/s3/f0");
    match renameat2(&a, &b, RENAME_NOREPLACE) {
        Err(err) if err.raw_os_error() == Some(EEXIST) => {}
        other => fail(format!("RENAME_NOREPLACE onto a file gave {other:?}")),
    }
    must(renameat2(&a, &b, RENAME_EXCHANGE), "RENAME_EXCHANGE");
    let (da, db) = (model.remove(&a).unwrap(), model.remove(&b).unwrap());
    model.insert(a, db);
    model.insert(b, da);
    let fresh = format!("{ROOT}/d0/s3/fresh");
    let from = format!("{ROOT}/d0/s3/f1");
    must(
        renameat2(&from, &fresh, RENAME_NOREPLACE),
        "RENAME_NOREPLACE",
    );
    let data = model.remove(&from).unwrap();
    model.insert(fresh, data);

    // An emptied directory goes.
    let dir = format!("{ROOT}/d7/s6");
    for f in 0..FILES {
        let path = format!("{dir}/f{f}");
        must(fs::remove_file(&path), &format!("removing {path}"));
        model.remove(&path);
    }
    must(fs::remove_dir(&dir), "removing an emptied directory");
}

fn truncates(model: &mut Model, rng: &mut Rng) {
    for d in 0..DIRS {
        for f in 0..FILES {
            let path = format!("{ROOT}/d{d}/s4/f{f}");
            let file = must(OpenOptions::new().write(true).open(&path), "opening");
            let inline = model[&path].len() < 200;
            let len = match f % 3 {
                0 => 0,
                1 => rng.below(3 * PAGE),
                _ => model[&path].len() + rng.below(6 * PAGE),
            };
            set_len(model, &file, &path, len);
            // Linux loses a write past a truncate that grew a file kept in
            // its inode: `inline_grow` covers that case on its own.
            if f % 5 == 0 && !inline {
                write_at(model, &file, &path, len + 100, b"tail");
            }
        }
    }
}

fn main() {
    let mut rng = Rng(0x7472_6565);
    let mut model = Model::new();
    must(fs::create_dir_all(ROOT), "creating /written/tree");
    tree(&mut model, &mut rng);
    renames_and_links(&mut model);
    truncates(&mut model, &mut rng);
    finish(&model, ROOT);
}
