//! Calls that x86_64 has from its first days and other architectures never
//! got, which C libraries of a few years ago still make: `getdents`, `utime`,
//! `utimes` and `futimesat`.

#[cfg(not(target_arch = "x86_64"))]
fn main() {
    cases::skip("calls of x86_64");
}

#[cfg(target_arch = "x86_64")]
fn main() {
    x86_64::listing();
    x86_64::times();
}

#[cfg(target_arch = "x86_64")]
mod x86_64 {
    use std::ffi::CString;
    use std::fs::{self, File};
    use std::io::{Seek, SeekFrom};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{symlink, MetadataExt};

    use cases::identity::{expect, must};
    use cases::raw::{call, Sys, EFAULT, EINVAL, ENOENT, ENOTDIR};

    const CWD: u64 = -100i64 as u64;
    const DT_DIR: u8 = 4;
    const DT_REG: u8 = 8;
    const DT_LNK: u8 = 10;

    #[derive(Debug, PartialEq)]
    struct Entry {
        inode: u64,
        next: i64,
        kind: u8,
        name: String,
    }

    /// The entries that one `list` of `dir` with room for `size` bytes gives.
    fn list(dir: &File, list: Sys, size: usize) -> Result<Vec<Entry>, i32> {
        let mut buffer = vec![0u8; size];
        let fd = dir.as_raw_fd() as u64;
        let length = call(list, [fd, buffer.as_mut_ptr() as u64, size as u64])?;
        let mut records = &buffer[..length as usize];
        let mut entries = Vec::new();
        while !records.is_empty() {
            let word = |at: usize| records[at..at + 8].try_into().unwrap();
            let length = usize::from(u16::from_ne_bytes([records[16], records[17]]));
            let (kind, name) = match list {
                Sys::getdents => (records[length - 1], &records[18..length - 1]),
                _ => (records[18], &records[19..length]),
            };
            let name = name.split(|byte| *byte == 0).next().unwrap();
            entries.push(Entry {
                inode: u64::from_ne_bytes(word(0)),
                next: i64::from_ne_bytes(word(8)),
                kind,
                name: String::from_utf8(name.to_vec()).unwrap(),
            });
            records = &records[length..];
        }
        Ok(entries)
    }

    pub fn listing() {
        let path = "/tmp/older-calls";
        must(fs::create_dir(path), "a directory");
        // Names of each length around the padding of a record.
        for length in 1..12 {
            let name = "n".repeat(length);
            must(fs::write(format!("{path}/{name}"), b""), "a file");
        }
        must(fs::create_dir(format!("{path}/within")), "a directory");
        must(symlink("nowhere", format!("{path}/link")), "a link");

        let mut dir = must(File::open(path), "the directory");
        let all = must(list(&dir, Sys::getdents64, 4096), "getdents64");
        expect(all.len(), 15, "the entries");
        for size in [4096, 64, 40] {
            must(dir.seek(SeekFrom::Start(0)), "a seek");
            let mut got = Vec::new();
            loop {
                let some = must(list(&dir, Sys::getdents, size), "getdents");
                if some.is_empty() {
                    break;
                }
                got.extend(some);
            }
            expect(&got, &all, &format!("with room for {size} bytes"));
        }
        let kind = |name: &str| all.iter().find(|entry| entry.name == name).unwrap().kind;
        let kinds = ["..", "within", "nnn", "link"].map(kind);
        expect(kinds, [DT_DIR, DT_DIR, DT_REG, DT_LNK], "the types");

        // From where an entry says that the next one is.
        must(dir.seek(SeekFrom::Start(all[6].next as u64)), "a seek");
        let rest = must(list(&dir, Sys::getdents, 4096), "the rest");
        expect(&rest[..], &all[7..], "after a seek");
        must(dir.seek(SeekFrom::Start(0)), "a seek");
        let small = list(&dir, Sys::getdents, 16);
        expect(small, Err(EINVAL), "no room for an entry");
        let file = must(File::open(format!("{path}/n")), "a file");
        let refused = list(&file, Sys::getdents, 4096);
        expect(refused, Err(ENOTDIR), "of a file");
        must(fs::remove_dir_all(path), "the end");
    }

    pub fn times() {
        let path = "/tmp/older-calls-times";
        must(fs::write(path, b"hello"), "a file");
        let file = must(File::open(path), "the file");
        let name = CString::new(path).unwrap();
        let at = name.as_ptr() as u64;
        let fd = file.as_raw_fd() as u64;
        let seen = || {
            let meta = must(file.metadata(), "stat");
            [
                (meta.atime(), meta.atime_nsec()),
                (meta.mtime(), meta.mtime_nsec()),
            ]
        };

        let seconds = [1_000i64, 2_000];
        expect(
            call(Sys::utime, [at, seconds.as_ptr() as u64]),
            Ok(0),
            "utime",
        );
        expect(seen(), [(1_000, 0), (2_000, 0)], "after utime");
        let micros = [3_000i64, 999_999, -5, 1];
        let micros = micros.as_ptr() as u64;
        expect(call(Sys::utimes, [at, micros]), Ok(0), "utimes");
        let then = [(3_000, 999_999_000), (-5, 1_000)];
        expect(seen(), then, "after utimes");
        for (what, args) in [
            ("the path", [CWD, at]),
            ("a descriptor and no path", [fd, 0]),
        ] {
            expect(call(Sys::utime, [at, 0]), Ok(0), "the time of the call");
            let now = seen();
            expect(now[0].0 > 1_000_000 && now[1] == now[0], true, "now");
            let args = [args[0], args[1], micros];
            expect(call(Sys::futimesat, args), Ok(0), what);
            expect(seen(), then, what);
        }

        // What `utimensat` takes for "now" and "as it is" is no microsecond.
        for wrong in [1_000_000i64, -1, (1 << 30) - 1, (1 << 30) - 2] {
            let times = [1i64, 0, 1, wrong];
            let refused = call(Sys::utimes, [at, times.as_ptr() as u64]);
            expect(refused, Err(EINVAL), &format!("{wrong} microseconds"));
        }
        expect(call(Sys::utimes, [at, 1]), Err(EFAULT), "times nowhere");
        expect(
            call(Sys::utimes, [0, micros]),
            Err(EFAULT),
            "a path nowhere",
        );
        expect(seen(), then, "nothing changed");
        must(fs::remove_file(path), "the end");
        for old in [Sys::utime, Sys::utimes] {
            expect(call(old, [at, 0]), Err(ENOENT), "a file that is gone");
        }
    }
}
