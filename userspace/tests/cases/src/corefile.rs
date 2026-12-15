//! Core dumps: how to ask for them, and how to read the files.

use std::ffi::c_int;
use std::fs;

use super::identity::must;
use super::raw::{call, Sys};
use super::{fail, sys};

pub const PATTERN: &str = "/proc/sys/kernel/core_pattern";

pub const SIGQUIT: c_int = 3;
pub const SIGABRT: c_int = 6;

/// What the status of a process has if there is a core dump.
pub const DUMPED: c_int = 0x80;

pub const NT_PRSTATUS: u32 = 1;
pub const NT_PRFPREG: u32 = 2;
pub const NT_PRPSINFO: u32 = 3;
pub const NT_AUXV: u32 = 6;
pub const NT_FILE: u32 = 0x4649_4c45;
pub const NT_SIGINFO: u32 = 0x5349_4749;

const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;

/// Writes a kernel setting.
pub fn set(path: &str, value: &str) {
    if let Err(err) = fs::write(path, value) {
        fail(format!("{value:?} to {path}: {err}"));
    }
}

/// Reads a kernel setting without its newline.
pub fn get(path: &str) -> String {
    match fs::read_to_string(path) {
        Ok(text) => text.trim_end_matches('\n').to_owned(),
        Err(err) => fail(format!("{path}: {err}")),
    }
}

/// `RLIMIT_CORE` of the calling process from here on.
pub fn limit(bytes: u64) {
    const RLIMIT_CORE: u64 = 4;
    let limit = [bytes, u64::MAX];
    must(
        call(Sys::prlimit64, [0, RLIMIT_CORE, limit.as_ptr() as u64, 0]),
        "RLIMIT_CORE",
    );
}

/// Ends the calling process with `signal`.
pub fn end_by(signal: c_int) -> ! {
    // SAFETY: signals this process.
    unsafe { sys::kill(sys::getpid(), signal) };
    loop {
        // SAFETY: waiting for the signal to come.
        unsafe { sys::pause() };
    }
}

/// A part of a core file that stands for memory, or holds the notes.
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub kind: u32,
    /// The `PF_*` bits.
    pub flags: u32,
    pub offset: u64,
    pub address: u64,
    pub in_file: u64,
    pub in_memory: u64,
}

impl Segment {
    pub fn holds(&self, address: u64) -> bool {
        self.kind == PT_LOAD && (self.address..self.address + self.in_memory).contains(&address)
    }
}

#[derive(Clone, Debug)]
pub struct Note {
    pub kind: u32,
    pub name: String,
    pub data: Vec<u8>,
}

impl Note {
    pub fn u32(&self, at: usize) -> u32 {
        u32::from_ne_bytes(self.data[at..at + 4].try_into().unwrap())
    }

    pub fn u64(&self, at: usize) -> u64 {
        u64::from_ne_bytes(self.data[at..at + 8].try_into().unwrap())
    }

    /// The text at `at`, up to the zero that ends it.
    pub fn text(&self, at: usize) -> String {
        let text = self.data[at..].split(|&byte| byte == 0).next().unwrap();
        String::from_utf8_lossy(text).into_owned()
    }

    /// The thread that an `NT_PRSTATUS` note is about.
    pub fn tid(&self) -> i32 {
        self.u32(32) as i32
    }

    /// The `n`th general register in an `NT_PRSTATUS` note.
    pub fn register(&self, n: usize) -> u64 {
        self.u64(112 + n * 8)
    }
}

pub struct CoreFile {
    pub data: Vec<u8>,
    pub segments: Vec<Segment>,
    pub notes: Vec<Note>,
}

impl CoreFile {
    pub fn open(path: &str) -> CoreFile {
        match fs::read(path) {
            Ok(data) => CoreFile::parse(data),
            Err(err) => fail(format!("{path}: {err}")),
        }
    }

    /// Takes the file apart, of which the memory may be missing.
    pub fn parse(data: Vec<u8>) -> CoreFile {
        let half = |at: usize| u16::from_ne_bytes(data[at..at + 2].try_into().unwrap());
        let word = |at: usize| u32::from_ne_bytes(data[at..at + 4].try_into().unwrap());
        let long = |at: usize| u64::from_ne_bytes(data[at..at + 8].try_into().unwrap());
        let machine = if cfg!(target_arch = "x86_64") {
            62
        } else {
            183
        };
        if data.len() < 64 || data[..7] != *b"\x7fELF\x02\x01\x01" {
            fail("the core file is no ELF file");
        }
        if (half(16), half(18), half(54)) != (4, machine, 56) {
            fail(format!("the header of the core file is {:?}", &data[..64]));
        }
        let table = long(32) as usize;
        let segments: Vec<_> = (0..half(56) as usize)
            .map(|index| table + index * 56)
            .map(|at| Segment {
                kind: word(at),
                flags: word(at + 4),
                offset: long(at + 8),
                address: long(at + 16),
                in_file: long(at + 32),
                in_memory: long(at + 40),
            })
            .collect();
        let mut notes = Vec::new();
        for segment in segments.iter().filter(|segment| segment.kind == PT_NOTE) {
            let mut at = segment.offset as usize;
            let end = at + segment.in_file as usize;
            while at < end {
                let (name, size, kind) = (word(at), word(at + 4), word(at + 8));
                at += 12;
                let name_end = at + name as usize;
                let name = String::from_utf8_lossy(&data[at..name_end - 1]).into_owned();
                at = name_end.next_multiple_of(4);
                let contents = data[at..at + size as usize].to_vec();
                at = (at + size as usize).next_multiple_of(4);
                notes.push(Note {
                    kind,
                    name,
                    data: contents,
                });
            }
        }
        CoreFile {
            data,
            segments,
            notes,
        }
    }

    pub fn notes(&self, kind: u32) -> impl Iterator<Item = &Note> {
        self.notes.iter().filter(move |note| note.kind == kind)
    }

    pub fn note(&self, kind: u32) -> &Note {
        match self.notes(kind).next() {
            Some(note) => note,
            None => fail(format!("the core file has no note {kind:#x}")),
        }
    }

    /// The segment of the mapping at `address`.
    pub fn segment(&self, address: u64) -> Segment {
        let found = (self.segments.iter()).find(|segment| segment.holds(address));
        *found.unwrap_or_else(|| fail(format!("the core file says nothing of {address:#x}")))
    }

    /// The `len` bytes that memory had at `address`, if the file has them.
    pub fn memory(&self, address: u64, len: usize) -> Option<&[u8]> {
        let segment = self.segment(address);
        let at = address - segment.address;
        if at + len as u64 > segment.in_file {
            return None;
        }
        let start = (segment.offset + at) as usize;
        self.data.get(start..start + len)
    }
}
