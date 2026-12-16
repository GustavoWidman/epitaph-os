//! What a program finds when it starts, and the calls that its architecture
//! has in another way.

use std::ffi::{c_char, CStr};
use std::fs;
use std::os::unix::fs::PermissionsExt;

use abi::{native::translation::START, Personality, Sysno};
use cases::identity::{expect, must};
use cases::raw::{call, Sys};

use super::foreign::{BASE, ENTRY, MACHINE, PERSONALITY, SIZE};
use super::program::{machine, program, Program};

const AT_PHDR: u64 = 3;
const AT_PHNUM: u64 = 5;
const AT_BASE: u64 = 7;
const AT_ENTRY: u64 = 9;
const AT_PLATFORM: u64 = 15;
const AT_HWCAP: u64 = 16;
const AT_EXECFN: u64 = 31;
const AT_SYSINFO_EHDR: u64 = 33;

const ENOSYS: i32 = 38;

fn string_at(address: u64) -> String {
    // SAFETY: the addresses come from the program's auxiliary vector.
    let string = unsafe { CStr::from_ptr(address as *const c_char) };
    string.to_str().unwrap().to_owned()
}

fn read(path: &str) -> String {
    let bytes = must(fs::read(path), path);
    String::from_utf8(bytes).unwrap()
}

fn is_below(address: u64) -> bool {
    address < START
}

pub fn start(this: &Program) {
    let path = "/tmp/translated-program/program";
    let script = "/tmp/translated-program/script";
    let (want, started, name) = match this.arguments[1].as_str() {
        "script" => ([path, "script", script], script, "script"),
        name => ([path, name, "two words"], path, "program"),
    };
    let arguments: Vec<&str> = this.arguments.iter().map(String::as_str).collect();
    expect(&arguments[..], &want[..], "argv");
    expect(this.variable("ORDINARY").is_empty(), false, "the variable");
    expect(this.entry, BASE + ENTRY, "where the program starts");
    let vector = |kind| this.auxiliary(kind);
    expect(vector(AT_ENTRY), Some(this.entry), "AT_ENTRY");
    expect(vector(AT_PHDR), Some(BASE + 64), "AT_PHDR");
    expect(vector(AT_PHNUM), Some(1), "AT_PHNUM");
    expect(vector(AT_BASE), Some(0), "AT_BASE");
    expect(vector(AT_HWCAP), Some(0), "AT_HWCAP");
    expect(vector(AT_SYSINFO_EHDR), Some(0), "AT_SYSINFO_EHDR");
    let text = |kind| vector(kind).map(string_at);
    expect(text(AT_PLATFORM).as_deref(), Some(MACHINE), "AT_PLATFORM");
    expect(text(AT_EXECFN).as_deref(), Some(started), "AT_EXECFN");
    expect(is_below(this.sp), true, "the program's stack is below");
    let here = &raw const want as u64;
    expect(is_below(here), false, "the translator's stack is above");
    expect(
        is_below(start as *const () as u64),
        false,
        "its code is above",
    );

    let shown = must(fs::read_link("/proc/self/exe"), "/proc/self/exe");
    expect(shown.to_str(), Some(path), "/proc/self/exe");
    let line = want.join("\0") + "\0";
    expect(read("/proc/self/cmdline"), line, "/proc/self/cmdline");
    expect(read("/proc/self/comm").trim(), name, "/proc/self/comm");
    let vector: Vec<u64> = must(fs::read("/proc/self/auxv"), "/proc/self/auxv")
        .as_chunks()
        .0
        .iter()
        .map(|word| u64::from_ne_bytes(*word))
        .collect();
    let entry = vector.chunks(2).find(|pair| pair[0] == AT_ENTRY).unwrap()[1];
    expect(entry, this.entry, "AT_ENTRY in /proc/self/auxv");
}

pub fn interpreter(this: &Program) {
    let base = this.auxiliary(AT_BASE).unwrap();
    expect(base != 0 && is_below(base), true, "AT_BASE");
    expect(this.entry, base + ENTRY, "where the interpreter starts");
    expect(this.auxiliary(AT_ENTRY), Some(BASE + ENTRY), "AT_ENTRY");
}

pub fn memory(_this: &Program) {
    const LEN: u64 = 1 << 20;
    let anonymous = [0, LEN, 3, 0x22, u64::MAX, 0];
    let of_program = must(program(Sysno::mmap, anonymous), "the program's mmap");
    expect(is_below(of_program), true, "the program's memory is below");
    let own = must(call(Sys::mmap, anonymous), "the translator's mmap");
    expect(is_below(own), false, "the translator's memory is above");

    expect(call(Sys::brk, [0]), Ok(0), "the translator's brk");
    let heap = must(program(Sysno::brk, [0]), "the program's brk");
    expect(
        heap >= BASE + SIZE && is_below(heap),
        true,
        "the heap is after the program",
    );
    let end = heap + 0x3000;
    expect(program(Sysno::brk, [end]), Ok(end), "a larger heap");
    for address in [of_program, own, heap, BASE + SIZE - 8] {
        // SAFETY: all of it is memory of this process that nothing else uses.
        unsafe { (address as *mut u64).write_volatile(1) };
    }
    let maps = read("/proc/self/maps");
    for line in maps.lines() {
        let start = u64::from_str_radix(line.split('-').next().unwrap(), 16).unwrap();
        if !is_below(start) {
            cases::fail(format!("/proc/self/maps shows the translator: {line}"));
        }
    }
    let first = maps.lines().next().unwrap_or_default();
    expect(
        first.starts_with("00400000-") && first.ends_with("/program"),
        true,
        "the first mapping is the program's",
    );
}

pub fn layouts() {
    expect(
        machine(|buffer| program(Sysno::uname, [buffer]).map(drop)).as_str(),
        MACHINE,
        "the program's machine",
    );
    expect(
        machine(|buffer| call(Sys::uname, [buffer]).map(drop)).as_str(),
        std::env::consts::ARCH,
        "the translator's machine",
    );

    let path = "/tmp/translated-program/file";
    must(fs::write(path, [7; 1234]), "a file");
    must(
        fs::set_permissions(path, PermissionsExt::from_mode(0o640)),
        "chmod",
    );
    let path = c"/tmp/translated-program/file".as_ptr() as u64;
    let here = -100i64 as u64;
    let (directory, mode_at) = match PERSONALITY {
        Personality::LinuxX86_64 => (0o200000, 24),
        Personality::LinuxAarch64 => (0o40000, 16),
    };
    expect(
        program(Sysno::openat, [here, path, directory, 0]),
        Err(20),
        "O_DIRECTORY",
    );
    let file = must(program(Sysno::openat, [here, path, 0, 0]), "openat");
    let mut stat = [0u8; 256];
    let args = [file, stat.as_mut_ptr() as u64];
    must(program(Sysno::fstat, args), "fstat");
    let mode = u32::from_ne_bytes(stat[mode_at..][..4].try_into().unwrap());
    expect(mode, 0o100640, "st_mode");
    let size = u64::from_ne_bytes(stat[48..][..8].try_into().unwrap());
    expect(size, 1234, "st_size");

    // Two events, the second of which follows the first without a gap only on
    // x86-64.
    let poll = must(program(Sysno::epoll_create1, [0]), "epoll_create1");
    let (stride, value_at) = match PERSONALITY {
        Personality::LinuxX86_64 => (12, 4),
        Personality::LinuxAarch64 => (16, 8),
    };
    for value in [0x1111u64, 0x2222] {
        let mut ends = [0i32; 2];
        let args = [ends.as_mut_ptr() as u64, 0];
        must(program(Sysno::pipe2, args), "pipe2");
        let mut event = [0u8; 16];
        event[0] = 4;
        event[value_at..][..8].copy_from_slice(&value.to_ne_bytes());
        let args = [poll, 1, ends[1] as u64, event.as_ptr() as u64];
        must(program(Sysno::epoll_ctl, args), "epoll_ctl");
    }
    let mut events = [0u8; 64];
    let args = [poll, events.as_mut_ptr() as u64, 4, 0, 0, 8];
    expect(program(Sysno::epoll_pwait, args), Ok(2), "epoll_pwait");
    let values = [0, 1].map(|i| {
        let at = i * stride + value_at;
        u64::from_ne_bytes(events[at..][..8].try_into().unwrap())
    });
    expect(values, [0x1111, 0x2222], "what the events say");
}

/// What only a translator can do.
pub fn refused() {
    for sysno in [Sysno::rt_sigreturn, Sysno::rseq, Sysno::ptrace] {
        expect(program(sysno, []), Err(ENOSYS), &format!("{sysno:?}"));
    }
    if PERSONALITY == Personality::LinuxX86_64 {
        expect(program(Sysno::arch_prctl, []), Err(ENOSYS), "arch_prctl");
    }
}
