//! What `execve` makes of the files it reads: how far it follows `#!` lines
//! and where one ends, an interpreter of a program that is none, and a
//! segment that has no bytes in the file.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;

use cases::identity::{expect, must};
use cases::raw::{at, call, text, Sys, EIO, ELIBBAD, ELOOP, ENOEXEC};
use cases::{fail, sys};

const DIR: &str = "/tmp/exec-files";
/// Where the program and an interpreter load, and how far above each its
/// memory without bytes in the file is, of which it ends with the first.
const PROGRAM: u64 = 0x40_0000;
const INTERPRETER: u64 = 0x80_0000;
const ZEROS: u64 = 0x20_0000;

const CODE: usize = 0x200;
const PATH: usize = 0x300;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const READ: u32 = 4;
const READ_WRITE: u32 = 6;
const READ_EXECUTE: u32 = 5;

#[cfg(target_arch = "x86_64")]
const MACHINES: [u16; 2] = [62, 183];
#[cfg(target_arch = "aarch64")]
const MACHINES: [u16; 2] = [183, 62];

/// Ends with the byte at `address`, which has only bits 16 to 31.
#[cfg(target_arch = "x86_64")]
fn code(address: u64) -> Vec<u8> {
    let mut code = vec![0x0f, 0xb6, 0x3c, 0x25]; // movzx edi, byte [address]
    code.extend((address as u32).to_le_bytes());
    code.extend([0xb8, 60, 0, 0, 0]); // mov eax, 60
    code.extend([0x0f, 0x05]); // syscall
    code
}

#[cfg(target_arch = "aarch64")]
fn code(address: u64) -> Vec<u8> {
    let high = (address >> 16) as u32;
    let code = [
        0xd2a0_0000 | high << 5, // movz x0, high, lsl 16
        0x3940_0000,             // ldrb w0, [x0]
        0xd280_0ba8,             // mov x8, 93
        0xd400_0001,             // svc 0
    ];
    code.iter()
        .flat_map(|word: &u32| word.to_le_bytes())
        .collect()
}

/// A program for `base` that ends with the first byte of its memory without
/// bytes in the file, which says that they would be at `offset`. It names
/// `interpreter`, if there is one.
fn elf(base: u64, offset: u64, interpreter: Option<&[u8]>) -> Vec<u8> {
    let mut file = vec![0; 0x400];
    let zeros = base + ZEROS;
    let path = interpreter.unwrap_or_default();
    // Kind, flags, offset, address and the sizes in the file and in memory.
    let mut headers = vec![
        (PT_LOAD, READ_EXECUTE, 0, base, 0x400, 0x400),
        (PT_LOAD, READ_WRITE, offset, zeros + 0x10, 0, 0x100),
    ];
    if !path.is_empty() {
        let (place, len) = (PATH as u64, path.len() as u64);
        headers.push((PT_INTERP, READ, place, base + place, len, len));
    }
    file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    file[16..18].copy_from_slice(&2u16.to_le_bytes());
    file[18..20].copy_from_slice(&MACHINES[0].to_le_bytes());
    file[20..24].copy_from_slice(&1u32.to_le_bytes());
    file[24..32].copy_from_slice(&(base + CODE as u64).to_le_bytes());
    file[32..40].copy_from_slice(&64u64.to_le_bytes());
    file[52..54].copy_from_slice(&64u16.to_le_bytes());
    file[54..56].copy_from_slice(&56u16.to_le_bytes());
    file[56..58].copy_from_slice(&(headers.len() as u16).to_le_bytes());
    let table = file[64..].chunks_mut(56);
    for (entry, (kind, flags, offset, address, bytes, size)) in table.zip(headers) {
        entry[..4].copy_from_slice(&u32::to_le_bytes(kind));
        entry[4..8].copy_from_slice(&u32::to_le_bytes(flags));
        let fields = [offset, address, address, bytes, size, 0x1000];
        for (field, value) in entry[8..].chunks_mut(8).zip(fields) {
            field.copy_from_slice(&value.to_le_bytes());
        }
    }
    let code = code(zeros);
    file[CODE..][..code.len()].copy_from_slice(&code);
    file[PATH..][..path.len()].copy_from_slice(path);
    file
}

fn write(name: &str, contents: impl AsRef<[u8]>) -> String {
    let path = format!("{DIR}/{name}");
    must(fs::write(&path, contents), "write");
    let mode = Permissions::from_mode(0o755);
    must(fs::set_permissions(&path, mode), "chmod");
    path
}

/// Runs the program at `path`: how it ended, or the error of `execve`.
fn run(path: &str) -> Result<i32, i32> {
    let program = text(path);
    let argv = [at(&program), 0];
    let child = sys::spawn(|| {
        let args = [at(&program), argv.as_ptr() as u64, 0];
        let failed = call(Sys::execve, args);
        128 + failed.err().unwrap_or(0)
    });
    match sys::exit_code(sys::wait(child)) {
        Some(code) if code > 128 => Err(code - 128),
        Some(code) => Ok(code),
        None => fail(format!("{path} was killed")),
    }
}

fn segments() {
    let program = write("program", elf(PROGRAM, 0x10, None));
    expect(run(&program), Ok(0), "memory that has no bytes in the file");
    let past = write("past", elf(PROGRAM, 0x4000_0123, None));
    expect(run(&past), Ok(0), "memory with an offset past the file");
}

fn interpreters() {
    let named = |interpreter: &str, rest: &[u8]| {
        let path = [format!("{DIR}/{interpreter}").as_bytes(), rest].concat();
        run(&write("named", elf(PROGRAM, 0, Some(&path))))
    };
    write("interpreter", elf(INTERPRETER, 0, Some(b"/nowhere\0")));
    let what = "an interpreter that names one of its own";
    expect(named("interpreter", b"\0"), Ok(0), what);
    let what = "a path with more than one zero after it";
    expect(named("interpreter", b"\0\0\0"), Ok(0), what);
    write("words", "words ".repeat(20));
    expect(named("words", b"\0"), Err(ELIBBAD), "no program");
    write("short", "#!/bin/sh\n");
    expect(named("short", b"\0"), Err(EIO), "a file too short for one");
    let mut other = elf(INTERPRETER, 0, None);
    other[18..20].copy_from_slice(&MACHINES[1].to_le_bytes());
    write("other", other);
    expect(
        named("other", b"\0"),
        Err(ELIBBAD),
        "one of another machine",
    );
}

fn scripts() {
    let mut interpreter = format!("{DIR}/program");
    for depth in 1..=6 {
        interpreter = write(&depth.to_string(), format!("#!{interpreter}\n"));
        let wanted = if depth < 6 { Ok(0) } else { Err(ELOOP) };
        expect(run(&interpreter), wanted, &format!("{depth} scripts"));
    }
    // As much as counts of a line, whose rest would be another file's name.
    const COUNTS: usize = 256;
    let filled = format!("{DIR}/{:/>1$}program", "", COUNTS - DIR.len() - 10);
    expect(filled.len(), COUNTS - 2, "a path that fills the line");
    let cut = write("cut", format!("#!{filled}-or-another\n"));
    expect(run(&cut), Err(ENOEXEC), "a path that is cut");
    let long = format!("#!{DIR}/program {}\n", "x".repeat(COUNTS));
    let long = write("long", long);
    expect(run(&long), Ok(0), "an argument that is cut");
    let open = write("open", format!("#!{DIR}/program"));
    expect(run(&open), Ok(0), "a line that ends with the file");
    let zero = write("zero", format!("#!{DIR}/program\0more\n"));
    expect(run(&zero), Ok(0), "a line that a zero ends");
}

fn main() {
    let _ = fs::remove_dir_all(DIR);
    must(fs::create_dir(DIR), "mkdir");
    segments();
    interpreters();
    scripts();
    let _ = fs::remove_dir_all(DIR);
}
