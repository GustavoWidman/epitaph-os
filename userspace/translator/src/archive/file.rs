//! The directory of the snapshots. Every name in it is resolved relative to
//! an open descriptor of the directory, which this module never keeps while
//! the program runs.
extern crate alloc;
use super::records::evict;
use crate::{
    system::{self, number},
    HOST,
};
use abi::{
    resolve::RESOLVE_NO_SYMLINKS, AtFlags, OpenFlags as Flags, OpenHow, Pod, Sysno, AT_FDCWD,
};
use alloc::vec::Vec;
use core::mem::ManuallyDrop;
use epitaph::{call, Error, Result};
use translate::Arch;

#[cfg(target_arch = "aarch64")]
type Stat = abi::aarch64::Stat;
#[cfg(target_arch = "x86_64")]
type Stat = abi::x86_64::Stat;

/// All snapshots of one directory together.
const DIRECTORY_LIMIT: u64 = 512 << 20;
const HOUR: i64 = 3600;
/// After an update of a library or of the translator nobody asks for the old
/// files again.
const UNUSED: i64 = 30 * 24 * HOUR;
const KIND: u32 = 0o170000;
const REGULAR: u32 = 0o100000;
const DIRECTORY: u32 = 0o040000;
const EEXIST: i32 = 17;

pub fn euid() -> Option<u32> {
    // SAFETY: geteuid takes no arguments and reads no user memory.
    unsafe { call(number(Sysno::geteuid), [0; 6]) }
        .ok()?
        .try_into()
        .ok()
}

/// Whether the process has no more rights than any other of its user, all of
/// which can write to the directory. One that has a capability does, and so
/// does one whose memory the others may not see.
pub fn ordinary(uid: u32) -> bool {
    const PR_GET_DUMPABLE: u64 = 3;
    const VERSION_3: u32 = 0x2008_0522;
    let mut header = [VERSION_3, 0];
    // The effective, permitted and inheritable ones, in two halves.
    let mut sets = [[u32::MAX; 3]; 2];
    let args = [
        header.as_mut_ptr() as u64,
        sets.as_mut_ptr() as u64,
        0,
        0,
        0,
        0,
    ];
    // SAFETY: prctl takes no pointers here. capget may write to both arrays,
    // which have the size that this version has.
    let (dumpable, known) = unsafe {
        (
            call(number(Sysno::prctl), [PR_GET_DUMPABLE, 0, 0, 0, 0, 0]),
            call(number(Sysno::capget), args),
        )
    };
    let capable = sets.iter().any(|[_, permitted, _]| *permitted != 0);
    dumpable == Ok(1) && known.is_ok() && (uid == 0 || !capable)
}

/// Seconds since 1970, by the clock that file times come from.
fn now() -> Option<i64> {
    let mut time = [0i64; 2];
    // SAFETY: time is a writable timespec for CLOCK_REALTIME.
    unsafe {
        call(
            number(Sysno::clock_gettime),
            [0, time.as_mut_ptr() as u64, 0, 0, 0, 0],
        )
    }
    .ok()?;
    Some(time[0])
}

pub fn absolute(path: &[u8]) -> Option<Vec<u8>> {
    if path.is_empty() || path.contains(&0) {
        return None;
    }
    if path.starts_with(b"/") {
        return (path.len() < 4096).then(|| path.to_vec());
    }
    let mut cwd = [0u8; 4096];
    // SAFETY: getcwd has the full writable buffer for the duration of the call.
    let len = unsafe {
        call(
            number(Sysno::getcwd),
            [cwd.as_mut_ptr() as u64, cwd.len() as u64, 0, 0, 0, 0],
        )
    }
    .ok()? as usize;
    let base = cwd.get(..len.checked_sub(1)?)?;
    if !base.starts_with(b"/") || base.len() + 1 + path.len() >= 4096 {
        return None;
    }
    let mut out = Vec::with_capacity(base.len() + 1 + path.len());
    out.extend_from_slice(base);
    out.push(b'/');
    out.extend_from_slice(path);
    Some(out)
}

/// Tells one file from another, and from itself with other contents. An
/// inode number alone can come back as soon as its file is gone.
#[derive(Clone, Copy, PartialEq)]
pub struct Stamp {
    inode: u64,
    size: i64,
    modified: [i64; 2],
}

impl Stamp {
    fn new(stat: &Stat) -> Self {
        Self {
            inode: stat.st_ino,
            size: stat.st_size,
            modified: [seconds(stat)[0], stat.st_mtime_nsec as i64],
        }
    }
}

/// When a file was modified and when it changed. One of the two ABIs says
/// that without a sign.
fn seconds(stat: &Stat) -> [i64; 2] {
    [stat.st_mtime.to_ne_bytes(), stat.st_ctime.to_ne_bytes()].map(i64::from_ne_bytes)
}

fn fstatat(dir: u64, name: &[u8], flags: u64) -> Option<Stat> {
    debug_assert_eq!(name.last(), Some(&0));
    let mut stat = Stat::zeroed();
    // SAFETY: name ends in a NUL and stat is writable through the call.
    unsafe {
        call(
            number(Sysno::newfstatat),
            [dir, name.as_ptr() as u64, &raw mut stat as u64, flags, 0, 0],
        )
    }
    .ok()?;
    Some(stat)
}

/// What tells a file from every other one: which inode it is and when that
/// changed last. Replacing it, writing to it or setting its times changes
/// one of them. The device is not part of it, as an overlay has another one
/// each time that it is mounted.
fn identity(stat: &Stat) -> Option<[u64; 6]> {
    let [modified, changed] = seconds(stat);
    (stat.st_mode & KIND == REGULAR).then_some([
        stat.st_ino,
        stat.st_size as u64,
        modified as u64,
        stat.st_mtime_nsec,
        changed as u64,
        stat.st_ctime_nsec,
    ])
}

/// The identity of the file at a path that ends in a NUL.
pub fn status(path: &[u8]) -> Option<[u64; 6]> {
    identity(&fstatat(AT_FDCWD as u64, path, 0)?)
}

/// The identity and the first page of a file that the program has open. The
/// rest of a shorter one is zero, as in memory.
pub fn contents(descriptor: u64) -> Option<([u64; 6], [u8; system::PAGE])> {
    // It stays the program's.
    let file = ManuallyDrop::new(File(descriptor));
    let identity = identity(&file.stat()?)?;
    let mut first = [0; system::PAGE];
    let args = [
        descriptor,
        first.as_mut_ptr() as u64,
        first.len() as u64,
        0,
        0,
        0,
    ];
    // SAFETY: first is writable for its length, and pread leaves the offset
    // of the program alone.
    unsafe { call(number(Sysno::pread64), args) }.ok()?;
    Some((identity, first))
}

const STEMS: [&[u8]; 2] = [b"units-arm", b"units-x86"];
const TEMPORARY: &[u8] = b".tmp.";

fn stem() -> &'static [u8] {
    match HOST {
        Arch::Arm => STEMS[0],
        Arch::X86 => STEMS[1],
    }
}

/// A name in the directory, with a NUL after it.
#[derive(Clone, Copy, PartialEq)]
pub struct Name([u8; 48]);

impl Name {
    fn new(parts: &[&[u8]]) -> Self {
        let mut out = [0; 48];
        let mut at = 0;
        for part in parts {
            out[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        assert!(at < out.len());
        Self(out)
    }

    /// The file of what the translator `version` made of the file `digits`.
    pub fn snapshot(version: u64, digits: u64) -> Self {
        Self::new(&[stem(), b".", &hex(version), b".", &hex(digits)])
    }

    fn temporary() -> Option<Self> {
        let mut nonce = [0u8; 8];
        // SAFETY: getpid takes no arguments, and nonce is writable for its
        // length through getrandom.
        let (pid, got) = unsafe {
            (
                call(number(Sysno::getpid), [0; 6]).unwrap_or(0),
                call(
                    number(Sysno::getrandom),
                    [nonce.as_mut_ptr() as u64, nonce.len() as u64, 0, 0, 0, 0],
                ),
            )
        };
        let nonce = hex(u64::from_le_bytes(nonce));
        (got == Ok(8)).then(|| Self::new(&[stem(), TEMPORARY, &hex(pid), b".", &nonce]))
    }

    fn text(&self) -> &[u8] {
        let end = self.0.iter().position(|&b| b == 0).unwrap();
        &self.0[..end]
    }

    fn address(&self) -> u64 {
        self.0.as_ptr() as u64
    }
}

fn hex(value: u64) -> [u8; 16] {
    core::array::from_fn(|i| b"0123456789abcdef"[(value >> (60 - 4 * i)) as usize & 15])
}

fn is_hex(text: &[u8]) -> bool {
    text.len() == 16 && text.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Two numbers with a dot between them.
fn is_pair(text: &[u8]) -> bool {
    let halves = text.split_at_checked(16);
    halves.is_some_and(|(a, b)| is_hex(a) && b.strip_prefix(b".").is_some_and(is_hex))
}

#[derive(PartialEq)]
enum Kind {
    Snapshot,
    Temporary,
}

/// What a name in the directory is, if it is one of ours. `units-arm` and
/// `units-x86` alone are the names of a translator that has one file for all
/// programs.
fn kind(name: &[u8]) -> Option<Kind> {
    let rest = STEMS.iter().find_map(|stem| name.strip_prefix(*stem))?;
    if let Some(rest) = rest.strip_prefix(TEMPORARY) {
        return is_pair(rest).then_some(Kind::Temporary);
    }
    let pair = rest.strip_prefix(b".");
    (rest.is_empty() || pair.is_some_and(is_pair)).then_some(Kind::Snapshot)
}

struct File(u64);

impl Drop for File {
    fn drop(&mut self) {
        // SAFETY: close takes only the descriptor that this owns.
        unsafe {
            let _ = call(number(Sysno::close), [self.0, 0, 0, 0, 0, 0]);
        }
    }
}

impl File {
    fn stat(&self) -> Option<Stat> {
        let mut stat = Stat::zeroed();
        // SAFETY: stat is a valid writable buffer for the duration of fstat.
        unsafe {
            call(
                number(Sysno::fstat),
                [self.0, &raw mut stat as u64, 0, 0, 0, 0],
            )
        }
        .ok()?;
        Some(stat)
    }

    fn read(&self, size: usize) -> Option<Vec<u8>> {
        let mut bytes = Vec::<u8>::with_capacity(size);
        let mut done = 0;
        // SAFETY: the allocation has room for size bytes, and only a
        // complete pread loop makes any of them visible to Rust.
        unsafe {
            while done < size {
                let args = [
                    self.0,
                    bytes.as_mut_ptr().add(done) as u64,
                    (size - done) as u64,
                    done as u64,
                    0,
                    0,
                ];
                match call(number(Sysno::pread64), args) {
                    Ok(0) => return None,
                    Ok(n) => done += n as usize,
                    Err(Error(4)) => continue,
                    Err(_) => return None,
                }
            }
            bytes.set_len(size);
        }
        Some(bytes)
    }

    fn write(&self, data: &[u8]) -> Option<()> {
        let mut done = 0;
        while done < data.len() {
            let rest = &data[done..];
            let args = [self.0, rest.as_ptr() as u64, rest.len() as u64, 0, 0, 0];
            // SAFETY: write reads from the borrowed slice.
            match unsafe { call(number(Sysno::write), args) } {
                Ok(0) => return None,
                Ok(n) => done += n as usize,
                Err(Error(4)) => continue,
                Err(_) => return None,
            }
        }
        Some(())
    }
}

pub struct Directory {
    file: File,
    uid: u32,
    /// Its device and inode.
    pub identity: [u64; 2],
}

impl Directory {
    /// Opens a directory that nobody but `uid` can write to, without
    /// following a symbolic link in any part of the path.
    pub fn open(path: &[u8], uid: u32) -> Option<Self> {
        if path.is_empty() || path.len() >= 4096 || path.contains(&0) {
            return None;
        }
        let mut buf = [0u8; 4096];
        buf[..path.len()].copy_from_slice(path);
        let flags = Flags::O_RDONLY
            | Flags::O_DIRECTORY
            | Flags::O_NOFOLLOW
            | Flags::O_CLOEXEC
            | Flags::O_NONBLOCK;
        let how = OpenHow {
            flags: flags.encode(system::HOST).into(),
            mode: 0,
            resolve: RESOLVE_NO_SYMLINKS,
        };
        let args = [
            AT_FDCWD as u64,
            buf.as_ptr() as u64,
            &raw const how as u64,
            size_of::<OpenHow>() as u64,
            0,
            0,
        ];
        // SAFETY: buf is NUL-terminated and both buf and how live through openat2.
        let file = unsafe { call(number(Sysno::openat2), args) }
            .ok()
            .map(File)?;
        let stat = file.stat()?;
        (stat.st_mode & KIND == DIRECTORY && stat.st_uid == uid && stat.st_mode & 0o022 == 0)
            .then_some(Self {
                file,
                uid,
                identity: [stat.st_dev, stat.st_ino],
            })
    }

    fn open_file(&self, name: &Name, mode: Flags) -> Result<File> {
        let flags = mode | Flags::O_CLOEXEC | Flags::O_NOFOLLOW | Flags::O_NONBLOCK;
        let flags = flags.encode(system::HOST).into();
        let args = [self.file.0, name.address(), flags, 0o600, 0, 0];
        // SAFETY: name is NUL-terminated and lives through openat.
        unsafe { call(number(Sysno::openat), args) }.map(File)
    }

    fn stat(&self, name: &Name) -> Option<Stat> {
        fstatat(self.file.0, &name.0, AtFlags::AT_SYMLINK_NOFOLLOW.0.into())
    }

    pub fn stamp(&self, name: &Name) -> Option<Stamp> {
        self.stat(name).as_ref().map(Stamp::new)
    }

    /// The contents of a file that nobody but the user could have written,
    /// also not under another name.
    pub fn read(&self, name: &Name, limit: usize) -> Option<(Vec<u8>, Stamp)> {
        let file = self.open_file(name, Flags::O_RDONLY).ok()?;
        let stat = file.stat()?;
        if stat.st_mode & KIND != REGULAR
            || stat.st_uid != self.uid
            || stat.st_mode & 0o022 != 0
            || stat.st_nlink != 1
        {
            return None;
        }
        let size = usize::try_from(stat.st_size).ok()?;
        if !(8..=limit).contains(&size) {
            return None;
        }
        let data = file.read(size)?;
        self.used(&file, &stat);
        Some((data, Stamp::new(&file.stat()?)))
    }

    /// The modification time says when a file was last of use, to the hour,
    /// so that most starts write nothing.
    fn used(&self, file: &File, stat: &Stat) {
        if now().is_some_and(|now| now.abs_diff(seconds(stat)[0]) > HOUR as u64) {
            // SAFETY: without a path and times the call takes only the
            // descriptor. Where it may not write, the time stays.
            unsafe {
                let _ = call(number(Sysno::utimensat), [file.0, 0, 0, 0, 0, 0]);
            }
        }
    }

    /// Writes a complete file under a name of its own.
    pub fn write(&self, data: &[u8]) -> Option<Name> {
        if file_limit() < data.len() as u64 {
            return None;
        }
        for _ in 0..16 {
            let name = Name::temporary()?;
            let mode = Flags::O_WRONLY | Flags::O_CREAT | Flags::O_EXCL;
            let file = match self.open_file(&name, mode) {
                Ok(file) => file,
                Err(Error(EEXIST)) => continue,
                Err(_) => return None,
            };
            if file.write(data).is_none() {
                self.unlink(&name);
                return None;
            }
            return Some(name);
        }
        None
    }

    /// Gives a complete file its name, in the place of what has it.
    pub fn place(&self, new: &Name, name: &Name) -> Option<()> {
        let dir = self.file.0;
        let args = [dir, new.address(), dir, name.address(), 0, 0];
        // SAFETY: both names are NUL-terminated and live through the call.
        let result = unsafe { call(number(Sysno::renameat2), args) };
        if result.is_err() {
            self.unlink(new);
        }
        result.ok().map(drop)
    }

    pub fn unlink(&self, name: &Name) {
        // SAFETY: name is a NUL-terminated name in the directory.
        unsafe {
            let _ = call(
                number(Sysno::unlinkat),
                [self.file.0, name.address(), 0, 0, 0, 0],
            );
        }
    }

    /// Makes room for `size` bytes under the names of `own`, and removes what
    /// nobody has used for long and what writers that were killed left.
    pub fn tidy(&self, own: &[Name], size: usize) {
        let Some(now) = now() else { return };
        let mut snapshots = Vec::new();
        let mut stale = Vec::new();
        let mut room = size as u64;
        self.each(|name| {
            let Some(kind) = kind(name.text()).filter(|_| !own.contains(&name)) else {
                return;
            };
            let Some(stat) = self.stat(&name) else { return };
            let [modified, _] = seconds(&stat);
            if stat.st_mode & KIND != REGULAR || stat.st_uid != self.uid {
                return;
            }
            let limit = match kind {
                Kind::Snapshot => UNUSED,
                Kind::Temporary => HOUR,
            };
            if now.saturating_sub(modified) > limit {
                stale.push(name);
            } else if kind == Kind::Snapshot {
                snapshots.push((modified, stat.st_size as u64, name));
            } else {
                room = room.saturating_add(stat.st_size as u64);
            }
        });
        let gone = evict(&mut snapshots, room, DIRECTORY_LIMIT);
        for name in snapshots[..gone].iter().map(|file| &file.2).chain(&stale) {
            self.unlink(name);
        }
    }

    /// Visits the names that are no longer than ours.
    fn each(&self, mut visit: impl FnMut(Name)) {
        const NAME: usize = 19;
        let mut buf = [0u8; 4096];
        loop {
            let args = [
                self.file.0,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                0,
                0,
                0,
            ];
            // SAFETY: buf is writable for its length through getdents64.
            let len = match unsafe { call(number(Sysno::getdents64), args) } {
                Ok(0) | Err(_) => return,
                Ok(n) => n as usize,
            };
            let mut rest = &buf[..len];
            while rest.len() > NAME {
                let size = u16::from_le_bytes([rest[16], rest[17]]) as usize;
                let Some((entry, after)) = rest.split_at_checked(size.max(NAME)) else {
                    return;
                };
                let name = entry[NAME..].split(|&b| b == 0).next().unwrap();
                if name.len() < size_of::<Name>() {
                    visit(Name::new(&[name]));
                }
                rest = after;
            }
        }
    }
}

/// Writing past RLIMIT_FSIZE raises a signal that ends the program.
fn file_limit() -> u64 {
    const RLIMIT_FSIZE: u64 = 1;
    let mut limit = [u64::MAX; 2];
    let args = [0, RLIMIT_FSIZE, 0, limit.as_mut_ptr() as u64, 0, 0];
    // SAFETY: the call writes two words. When it fails there is no limit.
    unsafe {
        let _ = call(number(Sysno::prlimit64), args);
    }
    limit[0]
}
