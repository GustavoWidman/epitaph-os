//! What the tests share that mount a directory of the machine beside and use its
//! files.

use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::fail;
use crate::namespaces::{must, with_sys};
use crate::raw::{call, Sys};
use crate::sys;
use crate::turns::is_epitaph;

/// How long the attributes of a file and of a directory hold at most in these
/// mounts, and how long a test waits for new ones.
pub const ACTIMEO: &str = "actimeo=1";
const SOON: Duration = Duration::from_secs(4);

/// Looks at what keeps the next kernel from going on with the programs, a line
/// for each thing. Only Epitaph says that.
pub fn look_at_survey(look: impl FnOnce(&str)) {
    if !is_epitaph() {
        return;
    }
    let path = "/sys/kernel/epitaph_handover";
    with_sys(|| look(&must(fs::read_to_string(path), path)));
}

/// The names in a directory in their order.
pub fn entries(dir: &Path) -> Vec<String> {
    let entries = must(fs::read_dir(dir), "a directory");
    let name = |entry: io::Result<fs::DirEntry>| {
        let entry = must(entry, "an entry");
        entry.file_name().to_string_lossy().into_owned()
    };
    let mut names: Vec<String> = entries.map(name).collect();
    names.sort();
    names
}

/// Runs `check` as a user with no group beside `gid`.
pub fn as_user(uid: u64, gid: u64, check: impl FnOnce()) {
    let child = sys::spawn(|| {
        must(call(Sys::setgroups, [0, 0]), "setgroups");
        must(call(Sys::setresgid, [gid, gid, gid]), "setresgid");
        must(call(Sys::setresuid, [uid, uid, uid]), "setresuid");
        check();
        0
    });
    let status = sys::wait(child);
    if sys::exit_code(status) != Some(0) {
        fail(format!("as user {uid} of group {gid}: status {status:#x}"));
    }
}

/// Waits until `is_so`, as long as what is known may be used at most.
pub fn soon(what: &str, mut is_so: impl FnMut() -> bool) {
    let start = Instant::now();
    while !is_so() {
        if start.elapsed() > SOON {
            fail(format!("{what} is not seen"));
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Fails the test unless `is` has the bytes `wanted`.
pub fn same(what: &str, is: &[u8], wanted: &[u8]) {
    if is == wanted {
        return;
    }
    let at = is.iter().zip(wanted).position(|(is, wanted)| is != wanted);
    let (is, wanted) = (is.len(), wanted.len());
    fail(format!(
        "{what}: {is} bytes for {wanted}, the first other one at {at:?}"
    ));
}

pub fn drop_caches() {
    must(fs::write("/proc/sys/vm/drop_caches", "3"), "drop_caches");
}

/// Reads all of `file` in pieces of `size`.
pub fn in_pieces(file: &File, size: usize) -> Vec<u8> {
    let (mut all, mut piece) = (Vec::new(), vec![0; size]);
    loop {
        let count = must(file.read_at(&mut piece, all.len() as u64), "pread");
        if count == 0 {
            return all;
        }
        all.extend_from_slice(&piece[..count]);
    }
}

/// A file that is mapped.
pub struct Mapped {
    start: *mut u8,
    len: usize,
}

impl Mapped {
    /// One to be read and written.
    pub fn new(file: &File, len: usize) -> Mapped {
        const PROT_READ_WRITE: u64 = 3;
        Self::with(PROT_READ_WRITE, file, len)
    }

    pub fn to_read(file: &File, len: usize) -> Mapped {
        const PROT_READ: u64 = 1;
        Self::with(PROT_READ, file, len)
    }

    fn with(protection: u64, file: &File, len: usize) -> Mapped {
        const MAP_SHARED: u64 = 1;
        let fd = file.as_raw_fd() as u64;
        let args = [0, len as u64, protection, MAP_SHARED, fd, 0];
        let start = must(call(Sys::mmap, args), "mmap") as *mut u8;
        Mapped { start, len }
    }

    pub fn put(&self, at: usize, bytes: &[u8]) {
        assert!(at + bytes.len() <= self.len);
        for (index, &byte) in bytes.iter().enumerate() {
            // SAFETY: the kernel mapped so many bytes there to be written, and
            // no other thread uses them.
            unsafe { self.start.add(at + index).write_volatile(byte) };
        }
    }

    pub fn get(&self, at: usize, bytes: &mut [u8]) {
        assert!(at + bytes.len() <= self.len);
        for (index, byte) in bytes.iter_mut().enumerate() {
            // SAFETY: the kernel mapped so many bytes there, and no other
            // thread uses them.
            *byte = unsafe { self.start.add(at + index).read_volatile() };
        }
    }

    /// Where the byte `at` is, for a call that reads it.
    pub fn address(&self, at: usize) -> u64 {
        assert!(at < self.len);
        self.start as u64 + at as u64
    }

    pub fn try_sync(&self) -> Result<u64, i32> {
        const MS_SYNC: u64 = 4;
        call(Sys::msync, [self.start as u64, self.len as u64, MS_SYNC])
    }

    pub fn sync(&self) {
        must(self.try_sync(), "msync");
    }
}

impl Drop for Mapped {
    fn drop(&mut self) {
        let _ = call(Sys::munmap, [self.start as u64, self.len as u64]);
    }
}
