//! The core file: an ELF header, a program header for the notes and one for
//! each mapping, the notes, and the memory, which starts on a page of its
//! own. The notes say who the process was, why it ended, what its threads
//! had in their registers and which files it had mapped where.

use alloc::{sync::Arc, vec::Vec};

use abi::{
    ptrace::{ElfPrpsinfo, ElfPrstatusHead, NoteType},
    Pod, Siginfo,
};

const PAGE: u64 = 4096;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;

const ET_CORE: u16 = 4;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;

/// The most mappings the header has room to count, with the notes.
const MAX_MAPPINGS: usize = 0xfffe - 1;

/// The most bytes that Linux has `NT_FILE` take, `core_file_note_size_limit`.
pub const MAX_FILES: usize = 4 << 20;

/// One thread.
pub struct Thread {
    pub head: ElfPrstatusHead,
    /// `NT_PRSTATUS` as `ptrace` shows it.
    pub registers: Vec<u8>,
    /// The other register sets.
    pub sets: Vec<(NoteType, Vec<u8>)>,
}

/// A range of memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub start: u64,
    pub end: u64,
    /// The `PROT_*` bits.
    pub protection: u8,
    /// How much of it, from the start and in whole pages, the file holds.
    pub dumped: u64,
}

/// A range of memory that a file backs.
pub struct File {
    pub start: u64,
    pub end: u64,
    /// The page of the file that `start` has.
    pub page: u64,
    pub path: Arc<[u8]>,
}

/// What a core file says about a process before its memory.
pub struct Core<'a> {
    /// `e_machine`.
    pub machine: u16,
    pub process: ElfPrpsinfo,
    pub signal: Siginfo,
    /// The vector as the program found it on its stack.
    pub auxv: &'a [u8],
    pub files: &'a [File],
    /// The one that took the signal comes first.
    pub threads: &'a [Thread],
    pub mappings: &'a [Mapping],
}

impl Core<'_> {
    /// The mappings that the file has headers for.
    pub fn mappings(&self) -> &[Mapping] {
        &self.mappings[..self.mappings.len().min(MAX_MAPPINGS)]
    }

    /// Hands `emit` the start of the file, up to the memory of the first
    /// mapping, in pieces. Ends early when it returns `false`, and returns
    /// that.
    pub fn write(&self, emit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let files = files(self.files);
        let mut notes = 0;
        self.for_each_note(&files, &mut |_, parts| {
            notes += note_size(parts) as u64;
            true
        });
        let mappings = self.mappings();
        let headers = (EHDR_SIZE + PHDR_SIZE * (mappings.len() + 1)) as u64;
        let data = (headers + notes).next_multiple_of(PAGE);
        let segment = Segment {
            kind: PT_NOTE,
            flags: 0,
            offset: headers,
            address: 0,
            in_file: notes,
            in_memory: 0,
            align: 4,
        };
        if !emit(&self.header(mappings.len() as u16 + 1)) || !emit(&segment.header()) {
            return false;
        }
        let mut offset = data;
        for mapping in mappings {
            let segment = Segment {
                kind: PT_LOAD,
                flags: segment_flags(mapping.protection),
                offset,
                address: mapping.start,
                in_file: mapping.dumped,
                in_memory: mapping.end - mapping.start,
                align: PAGE,
            };
            if !emit(&segment.header()) {
                return false;
            }
            offset += mapping.dumped;
        }
        self.for_each_note(&files, &mut |kind, parts| emit(&note(kind, parts)))
            && emit(&[0; PAGE as usize][..(data - headers - notes) as usize])
    }

    fn header(&self, segments: u16) -> [u8; EHDR_SIZE] {
        let mut header = [0; EHDR_SIZE];
        let mut put = |at: usize, bytes: &[u8]| header[at..at + bytes.len()].copy_from_slice(bytes);
        // 64 bits, little-endian, version 1.
        put(0, b"\x7fELF\x02\x01\x01");
        put(16, &ET_CORE.to_le_bytes());
        put(18, &self.machine.to_le_bytes());
        put(20, &1u32.to_le_bytes());
        put(32, &(EHDR_SIZE as u64).to_le_bytes());
        put(52, &(EHDR_SIZE as u16).to_le_bytes());
        put(54, &(PHDR_SIZE as u16).to_le_bytes());
        put(56, &segments.to_le_bytes());
        header
    }

    /// Hands `visit` the kind and the contents, in parts, of every note, until
    /// it returns `false`. `files` is what `NT_FILE` holds.
    fn for_each_note(
        &self,
        files: &[u8],
        visit: &mut dyn FnMut(NoteType, &[&[u8]]) -> bool,
    ) -> bool {
        let process: [(NoteType, &[u8]); 4] = [
            (NoteType::NT_PRPSINFO, self.process.as_bytes()),
            (NoteType::NT_SIGINFO, self.signal.as_bytes()),
            (NoteType::NT_AUXV, self.auxv),
            (NoteType::NT_FILE, files),
        ];
        self.threads.iter().enumerate().all(|(index, thread)| {
            // Behind the registers comes `pr_fpvalid`: those of the floating
            // point unit are there as well. Padding ends it.
            let tail = [1u32, 0].map(u32::to_le_bytes);
            let status = [thread.head.as_bytes(), &thread.registers, &tail.concat()];
            let notes = match index {
                0 => &process[..],
                _ => &[],
            };
            visit(NoteType::NT_PRSTATUS, &status)
                && (notes.iter()).all(|&(kind, data)| data.is_empty() || visit(kind, &[data]))
                && thread.sets.iter().all(|(kind, set)| visit(*kind, &[set]))
        })
    }
}

/// The `PF_*` bits for `PROT_*` ones, which have them the other way around.
fn segment_flags(protection: u8) -> u32 {
    let bits = u32::from(protection);
    (bits & 1) << 2 | bits & 2 | (bits & 4) >> 2
}

struct Segment {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    in_file: u64,
    in_memory: u64,
    align: u64,
}

impl Segment {
    fn header(&self) -> [u8; PHDR_SIZE] {
        let mut header = [0; PHDR_SIZE];
        header[..4].copy_from_slice(&self.kind.to_le_bytes());
        header[4..8].copy_from_slice(&self.flags.to_le_bytes());
        let words = [
            self.offset,
            self.address,
            0,
            self.in_file,
            self.in_memory,
            self.align,
        ];
        for (place, word) in header[8..].chunks_exact_mut(8).zip(words) {
            place.copy_from_slice(&word.to_le_bytes());
        }
        header
    }
}

/// Whose numbers the kind of a note is one of.
fn name(kind: NoteType) -> &'static [u8] {
    match kind {
        NoteType::NT_PRSTATUS
        | NoteType::NT_PRFPREG
        | NoteType::NT_PRPSINFO
        | NoteType::NT_SIGINFO
        | NoteType::NT_AUXV
        | NoteType::NT_FILE => b"CORE\0",
        _ => b"LINUX\0",
    }
}

fn data_size(parts: &[&[u8]]) -> usize {
    parts.iter().map(|part| part.len()).sum()
}

/// The size of a note. Both names take up two words.
fn note_size(parts: &[&[u8]]) -> usize {
    12 + 8 + data_size(parts).next_multiple_of(4)
}

/// A note: its name and its contents, each up to a whole number of words.
fn note(kind: NoteType, parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(note_size(parts));
    let name = name(kind);
    for word in [name.len() as u32, data_size(parts) as u32, kind.0] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend_from_slice(name);
    out.resize(20, 0);
    for part in parts {
        out.extend_from_slice(part);
    }
    out.resize(note_size(parts), 0);
    out
}

/// The contents of `NT_FILE`: how many files, the size of a page, the ranges,
/// and then the paths, each with a zero behind it. Nothing if that is more
/// than [`MAX_FILES`] bytes, as on Linux.
fn files(files: &[File]) -> Vec<u8> {
    let size = files
        .iter()
        .map(|file| 24 + file.path.len() + 1)
        .sum::<usize>()
        + 16;
    let mut out = Vec::new();
    if size > MAX_FILES || out.try_reserve_exact(size).is_err() {
        return out;
    }
    let mut put = |word: u64| out.extend_from_slice(&word.to_le_bytes());
    put(files.len() as u64);
    put(PAGE);
    for file in files {
        put(file.start);
        put(file.end);
        put(file.page);
    }
    for file in files {
        out.extend_from_slice(&file.path);
        out.push(0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(data: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(data[at..at + 8].try_into().unwrap())
    }

    fn half(data: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
    }

    /// The notes of `head` as their name, kind and contents.
    fn read_notes(head: &[u8]) -> Vec<(Vec<u8>, u32, Vec<u8>)> {
        let offset = word(head, 64 + 8) as usize;
        let mut rest = &head[offset..offset + word(head, 64 + 32) as usize];
        let mut notes = vec![];
        while !rest.is_empty() {
            let [name, data, kind] = [0, 4, 8].map(|at| half(rest, at));
            let start = 12 + name.next_multiple_of(4) as usize;
            let end = start + data.next_multiple_of(4) as usize;
            notes.push((
                rest[12..12 + name as usize].to_vec(),
                kind,
                rest[start..start + data as usize].to_vec(),
            ));
            rest = &rest[end..];
        }
        notes
    }

    fn thread(pid: i32) -> Thread {
        Thread {
            head: ElfPrstatusHead {
                pr_pid: pid,
                ..ElfPrstatusHead::zeroed()
            },
            registers: vec![pid as u8; 216],
            sets: vec![
                (NoteType::NT_PRFPREG, vec![7; 512]),
                (NoteType::NT_X86_XSTATE, vec![8; 3]),
            ],
        }
    }

    fn head(mappings: &[Mapping]) -> Vec<u8> {
        let mut out = vec![];
        let files = [File {
            start: 0x1000,
            end: 0x2000,
            page: 5,
            path: Arc::from(&b"/bin/x"[..]),
        }];
        let core = Core {
            machine: 62,
            process: ElfPrpsinfo::zeroed(),
            signal: Siginfo::zeroed(),
            auxv: &[1; 16],
            files: &files,
            threads: &[thread(1), thread(2)],
            mappings,
        };
        assert!(core.write(&mut |piece| {
            out.extend_from_slice(piece);
            true
        }));
        assert!(!core.write(&mut |piece| piece.len() != 56));
        out
    }

    const MAPPINGS: [Mapping; 2] = [
        Mapping {
            start: 0x1000,
            end: 0x3000,
            protection: 1 | 4,
            dumped: 0x1000,
        },
        Mapping {
            start: 0x8000,
            end: 0x9000,
            protection: 1 | 2,
            dumped: 0x1000,
        },
    ];

    #[test]
    fn headers_lead_to_the_memory() {
        let head = head(&MAPPINGS);
        assert_eq!(&head[..7], b"\x7fELF\x02\x01\x01");
        assert_eq!(half(&head, 16), 62 << 16 | 4);
        assert_eq!(half(&head, 56) & 0xffff, 3);
        assert_eq!(head.len() % 4096, 0);
        let load = &head[64 + 56..];
        assert_eq!([half(load, 0), half(load, 4)], [1, 5]);
        assert_eq!(word(load, 8), head.len() as u64);
        assert_eq!(word(load, 16), 0x1000);
        assert_eq!([word(load, 32), word(load, 40)], [0x1000, 0x2000]);
        let load = &head[64 + 2 * 56..];
        assert_eq!([half(load, 0), half(load, 4)], [1, 6]);
        assert_eq!(word(load, 8), head.len() as u64 + 0x1000);
    }

    #[test]
    fn the_notes_of_the_process_follow_the_first_thread() {
        let notes = read_notes(&head(&MAPPINGS));
        let kinds: Vec<_> = notes.iter().map(|(_, kind, _)| *kind).collect();
        assert_eq!(
            kinds,
            [1, 3, 0x5349_4749, 6, 0x4649_4c45, 2, 0x202, 1, 2, 0x202]
        );
        assert_eq!(notes[0].0, b"CORE\0");
        assert_eq!(notes[6].0, b"LINUX\0");
        // `sizeof(struct elf_prstatus)` on x86_64.
        assert_eq!(notes[0].2.len(), 336);
        assert_eq!(half(&notes[7].2, 32), 2);
    }

    #[test]
    fn files_have_their_ranges_before_their_paths() {
        let notes = read_notes(&head(&MAPPINGS));
        let files = &notes[4].2;
        let words: Vec<_> = (0..5).map(|index| word(files, index * 8)).collect();
        assert_eq!(words, [1, 4096, 0x1000, 0x2000, 5]);
        assert_eq!(&files[40..], b"/bin/x\0");
    }

    #[test]
    fn more_mappings_than_the_header_counts_are_left_out() {
        let many = vec![MAPPINGS[0]; 0x1_0000];
        let head = head(&many);
        assert_eq!(half(&head, 56) & 0xffff, 0xfffe);
    }
}
