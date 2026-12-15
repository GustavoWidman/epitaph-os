//! `/proc/<pid>/mem`: the memory of a process as a file, where offsets are
//! addresses. A debugger writes its breakpoints through it, so it changes
//! what the process itself may not.

use std::ffi::c_int;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use cases::identity::{expect, must};
use cases::raw::{self, call, Sys};
use cases::supervise::{close, pause, put_down, until};
use cases::{fail, sys, trace::*};

const PAGE: usize = 4096;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 1;
const MAP_PRIVATE: u64 = 2;
const MAP_ANONYMOUS: u64 = 0x20;
const EIO: i32 = 5;

fn map(protection: u64, flags: u64) -> u64 {
    let args = [
        0,
        2 * PAGE as u64,
        protection,
        flags | MAP_ANONYMOUS,
        u64::MAX,
        0,
    ];
    must(call(Sys::mmap, args), "mmap")
}

fn open(pid: Pid) -> File {
    let path = format!("/proc/{pid}/mem");
    let file = OpenOptions::new().read(true).write(true).open(&path);
    file.unwrap_or_else(|err| fail(format!("{path}: {err}")))
}

fn read(file: &File, len: usize, at: u64) -> Result<Vec<u8>, i32> {
    let mut data = vec![0; len];
    let read = file.read_at(&mut data, at);
    read.map(|len| data[..len].to_vec())
        .map_err(|err| err.raw_os_error().unwrap_or(0))
}

fn write(file: &File, data: &[u8], at: u64) -> Result<usize, i32> {
    let written = file.write_at(data, at);
    written.map_err(|err| err.raw_os_error().unwrap_or(0))
}

/// What a child and the caller look at, at the same addresses. Only the first
/// page of `private` is there in the child.
struct Memory {
    private: u64,
    readable: u64,
    shared: u64,
    hidden: u64,
}

fn reaches(file: &File, memory: &Memory) {
    let page = PAGE as u64;
    expect(read(file, 4, memory.private), Ok(b"abcd".to_vec()), "read");
    expect(write(file, b"xy", memory.private + 1), Ok(2), "write");
    let at = memory.private;
    expect(read(file, 4, at), Ok(b"axyd".to_vec()), "what was written");
    // Over what the process may only read, as its own copy.
    expect(
        write(file, b"brk", memory.readable),
        Ok(3),
        "a read-only page",
    );
    let readable = read(file, 4, memory.readable);
    expect(readable, Ok(b"brk\0".to_vec()), "a read-only page");
    // Not what others see as well.
    let shared = write(file, b"brk", memory.shared);
    expect(shared, Err(EIO), "a read-only page shared with others");
    expect(
        read(file, 2, memory.shared),
        Ok(vec![0, 0]),
        "a shared page",
    );
    // Without any right to it, it still opens up.
    expect(write(file, b"hid", memory.hidden), Ok(3), "a closed page");
    let hidden = read(file, 3, memory.hidden);
    expect(hidden, Ok(b"hid".to_vec()), "a closed page");

    // Up to the end of what there is, and nothing from where nothing is.
    let end = memory.private + 2 * page;
    let cut = read(file, 8, end - page - 4).map(|data| data.len());
    expect(cut, Ok(4), "a read into a hole");
    expect(read(file, 8, end - page), Err(EIO), "a hole");
    let cut = write(file, b"12345678", end - page - 4);
    expect(cut, Ok(4), "a write into a hole");
    expect(write(file, b"1", end - page), Err(EIO), "a write to a hole");
    expect(read(file, 0, end - page), Ok(vec![]), "nothing of a hole");
    expect(read(file, 8, 0), Err(EIO), "address 0");
}

fn seeks(mut file: &File) {
    let mut seek = |to| file.seek(to).map_err(|err| err.raw_os_error());
    expect(seek(SeekFrom::Start(0x1000)), Ok(0x1000), "SEEK_SET");
    expect(seek(SeekFrom::Current(-0x800)), Ok(0x800), "SEEK_CUR");
    expect(seek(SeekFrom::End(0)), Err(Some(raw::EINVAL)), "SEEK_END");
    // Addresses have no sign.
    extern "C" {
        fn lseek(fd: c_int, offset: i64, whence: c_int) -> i64;
    }
    let high = 1 << 63 | 0x1000;
    // SAFETY: plain libc call.
    let at = unsafe { lseek(file.as_raw_fd(), high as i64, 0) };
    expect(at as u64, high, "a high address");
    let read = file.read(&mut [0; 8]).map_err(|err| err.raw_os_error());
    expect(read, Err(Some(EIO)), "the memory of the kernel");
}

/// The file stays with the memory it was opened on.
fn outlives(memory: &Memory) {
    let (read_end, write_end) = sys::pipe_pair();
    let pid = sys::spawn(|| {
        cases::supervise::end_with_parent();
        let mut byte = 0u8;
        // SAFETY: the buffer has room for the byte.
        unsafe { sys::read(read_end, (&raw mut byte).cast(), 1) };
        let program = raw::text("/proc/self/exe");
        let argument = raw::text("pause");
        let argv = [raw::at(&program), raw::at(&argument), 0];
        let args = [argv[0], argv.as_ptr() as u64, 0];
        let _ = call(Sys::execve, args);
        1
    });
    let file = open(pid);
    expect(read(&file, 1, memory.private), Ok(b"a".to_vec()), "a child");
    let own = std::fs::read_link("/proc/self/exe").ok();
    let _ = sys::write_all(write_end, &[1]);
    let runs = || {
        let line = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
        line.ends_with(b"pause\0") && std::fs::read_link(format!("/proc/{pid}/exe")).ok() == own
    };
    until("the child runs a new program", runs);
    let gone = read(&file, 1, memory.private);
    expect(gone, Ok(vec![]), "the memory of a program that is gone");
    expect(write(&file, b"a", memory.private), Ok(0), "a write to it");
    put_down(pid);
    let gone = File::open(format!("/proc/{pid}/mem")).map(drop);
    expect(gone.is_err(), true, "the memory of nobody");
    close(read_end);
    close(write_end);
}

/// A breakpoint written into the code of a process that runs.
fn breakpoint() {
    #[inline(never)]
    extern "C" fn target() -> c_int {
        std::hint::black_box(7)
    }
    let trap: &[u8] = if cfg!(target_arch = "x86_64") {
        &[0xcc]
    } else {
        &[0x00, 0x00, 0x20, 0xd4]
    };
    let at = target as *const () as u64;
    let child = traced(0, || {
        c_int::from(std::hint::black_box(target as extern "C" fn() -> c_int)() != 7)
    });
    let file = open(child);
    let held = must(read(&file, trap.len(), at), "reading code");
    expect(write(&file, trap, at), Ok(trap.len()), "writing code");
    go_on(child, 0);
    expect_next(child, Event::Signal(SIGTRAP), "the breakpoint");
    expect(write(&file, &held, at), Ok(held.len()), "writing code");
    let mut registers = Registers::of(child);
    registers.set_pc(at);
    registers.set(child);
    go_on(child, 0);
    expect_next(child, Event::Exited(0), "the end");
    expect(target(), 7, "the code of this process");
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("pause") {
        pause();
    }
    let memory = Memory {
        private: map(PROT_READ | PROT_WRITE, MAP_PRIVATE),
        readable: map(PROT_READ, MAP_PRIVATE),
        shared: map(PROT_READ, MAP_SHARED),
        hidden: map(0, MAP_PRIVATE),
    };
    // SAFETY: the mapping is the test's own.
    unsafe { std::ptr::copy(b"abcd".as_ptr(), memory.private as *mut u8, 4) };
    let pid = sys::spawn(|| {
        let second = memory.private + PAGE as u64;
        must(call(Sys::munmap, [second, PAGE as u64]), "munmap");
        pause()
    });
    until("the child sleeps", || state_of(pid) == 'S');
    let file = open(pid);
    reaches(&file, &memory);
    // SAFETY: as above.
    let own = unsafe { std::slice::from_raw_parts(memory.private as *const u8, 4) };
    expect(own, b"abcd", "the memory of the parent");
    seeks(&file);
    put_down(pid);
    outlives(&memory);
    breakpoint();
}
