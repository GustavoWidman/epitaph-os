//! Linux login records. musl's utmp calls are stubs, so write the glibc
//! format used by NixOS getty and login. Only update files that exist.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};

use crate::sys;
use unit::value::{Exit, SEC};

// x86-64 shares records with 32-bit programs. AArch64 uses native longs
// for the session and both time fields.
#[cfg(target_arch = "x86_64")]
type Word = i32;
#[cfg(target_arch = "aarch64")]
type Word = i64;
const WORD: usize = size_of::<Word>();
const TIME: usize = 336 + WORD;
const SIZE: usize = if WORD == 4 { 384 } else { 400 };
type Record = [u8; SIZE];
const INIT: i16 = 5;
const DEAD: i16 = 8;

fn timestamp(record: &mut Record) {
    let now = sys::clock().realtime;
    record[TIME..TIME + WORD].copy_from_slice(&((now / SEC) as Word).to_ne_bytes());
    record[TIME + WORD..TIME + 2 * WORD].copy_from_slice(&((now % SEC) as Word).to_ne_bytes());
}

fn open(path: &str, append: bool) -> io::Result<Option<File>> {
    let file = OpenOptions::new()
        .read(!append)
        .write(true)
        .append(append)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path);
    let file = match file {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        file => file?,
    };
    // SAFETY: a zeroed flock specifies the entire file from SEEK_SET.
    let mut lock: libc::flock = unsafe { std::mem::zeroed() };
    lock.l_type = libc::F_WRLCK as _;
    // SAFETY: the descriptor and lock are live. Never block PID 1 on a reader.
    sys::check(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETLK, &lock) })?;
    Ok(Some(file))
}

fn slot(file: &File, id: [u8; 4]) -> io::Result<(u64, Option<Record>)> {
    let size = file.metadata()?.len();
    let mut offset = 0;
    let mut record = [0; SIZE];
    while offset + SIZE as u64 <= size {
        file.read_exact_at(&mut record, offset)?;
        let kind = i16::from_ne_bytes([record[0], record[1]]);
        if (INIT..=DEAD).contains(&kind) && record[40..44] == id {
            return Ok((offset, Some(record)));
        }
        offset += SIZE as u64;
    }
    Ok((offset, None))
}

fn append(record: &Record) -> io::Result<()> {
    if let Some(mut history) = open("/var/log/wtmp", true)? {
        history.write_all(record)?;
    }
    Ok(())
}

pub fn init(id: [u8; 4], line: &str) -> io::Result<()> {
    let mut record = [0; SIZE];
    record[..2].copy_from_slice(&INIT.to_ne_bytes());
    record[4..8].copy_from_slice(&std::process::id().to_ne_bytes());
    let len = line.len().min(32);
    record[8..8 + len].copy_from_slice(&line.as_bytes()[..len]);
    record[40..44].copy_from_slice(&id);
    // SAFETY: getsid(0) returns the caller's session.
    let sid = unsafe { libc::getsid(0) } as Word;
    record[336..TIME].copy_from_slice(&sid.to_ne_bytes());
    timestamp(&mut record);
    if let Some(file) = open("/run/utmp", false)? {
        let (offset, _) = slot(&file, id)?;
        file.write_all_at(&record, offset)?;
    }
    append(&record)
}

pub fn dead(id: [u8; 4], pid: i32, exit: Exit) -> io::Result<()> {
    let Some(file) = open("/run/utmp", false)? else {
        return Ok(());
    };
    let (offset, Some(mut record)) = slot(&file, id)? else {
        return Ok(());
    };
    if record[4..8] != pid.to_ne_bytes() {
        return Ok(());
    }
    let (code, status) = match exit {
        Exit::Status(n) => (libc::CLD_EXITED, n),
        Exit::Signal { signal, core } => (
            if core {
                libc::CLD_DUMPED
            } else {
                libc::CLD_KILLED
            },
            signal,
        ),
    };
    record[..2].copy_from_slice(&DEAD.to_ne_bytes());
    record[44..332].fill(0);
    record[332..334].copy_from_slice(&(code as i16).to_ne_bytes());
    record[334..336].copy_from_slice(&(status as i16).to_ne_bytes());
    record[TIME..TIME + 2 * WORD].fill(0);
    file.write_all_at(&record, offset)?;
    timestamp(&mut record);
    append(&record)
}
