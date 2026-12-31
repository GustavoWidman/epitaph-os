//! The kernel's file, as far as whoever starts the kernel reads it: an ELF
//! executable at fixed addresses, and the note that says which kind of
//! [`BootInfo`](crate::BootInfo) it takes.

use core::ops::Range;

use crate::{KERNEL_IMAGE_BASE, KERNEL_IMAGE_END, PAGE_SIZE};

const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
const ELF_CLASS_64: u8 = 2;
const ELF_DATA_LE: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const ELF_HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;

/// The name of the project's notes, with the zero that ends it.
const NOTE_NAME: [u8; 8] = *b"Epitaph\0";
/// The type of the note with the version of the boot information that the
/// kernel takes, four bytes.
pub const NOTE_BOOT_VERSION: u32 = 1;
/// The type of the note that says which programs of another kernel go on under
/// this one. The `handover` crate has what it holds.
pub const NOTE_HANDOVER: u32 = 2;
/// The type of the note with the paths below `/proc/sys` that the kernel sets as
/// another one had them, as the `handover` crate reads them.
pub const NOTE_SETTINGS: u32 = 3;

/// The name and the type of the note in which a linker puts the build ID.
const NOTE_BUILD_ID: ([u8; 4], u32) = (*b"GNU\0", 3);

/// A note in a kernel's file. Who starts the kernel cannot ask it once it
/// runs.
#[repr(C)]
pub struct Note<T> {
    name_len: u32,
    value_len: u32,
    kind: u32,
    name: [u8; 8],
    value: T,
}

impl<T> Note<T> {
    /// `T` is made of whole words, without gaps.
    pub const fn new(kind: u32, value: T) -> Self {
        assert!(align_of::<T>() <= 4 && size_of::<T>().is_multiple_of(4));
        Self {
            name_len: NOTE_NAME.len() as u32,
            value_len: size_of::<T>() as u32,
            kind,
            name: NOTE_NAME,
            value,
        }
    }
}

/// The CPUs a kernel can be for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    X86_64,
    Aarch64,
}

impl Machine {
    /// The one that this is compiled for.
    pub const THIS: Self = match cfg!(target_arch = "aarch64") {
        true => Self::Aarch64,
        false => Self::X86_64,
    };

    /// Its number in ELF files.
    pub const fn number(self) -> u16 {
        match self {
            Self::X86_64 => EM_X86_64,
            Self::Aarch64 => EM_AARCH64,
        }
    }
}

pub struct KernelImage<'a> {
    entry: u64,
    machine: Machine,
    segments: ProgramHeaders<'a>,
}

impl<'a> KernelImage<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, &'static str> {
        if data.len() < ELF_HEADER_SIZE {
            return Err("kernel ELF too small");
        }
        if &data[0..4] != ELF_MAGIC {
            return Err("kernel ELF has invalid magic");
        }
        if data[4] != ELF_CLASS_64 {
            return Err("kernel ELF is not ELF64");
        }
        if data[5] != ELF_DATA_LE {
            return Err("kernel ELF is not little-endian");
        }

        let elf_type = read_u16(data, 16)?;
        if elf_type != ET_EXEC {
            return Err("kernel ELF is not ET_EXEC");
        }

        let machine = match read_u16(data, 18)? {
            EM_X86_64 => Machine::X86_64,
            EM_AARCH64 => Machine::Aarch64,
            _ => return Err("kernel ELF machine is unsupported"),
        };

        let entry = read_u64(data, 24)?;
        let phoff = to_usize(read_u64(data, 32))?;
        let phentsize = usize::from(read_u16(data, 54)?);
        let phnum = usize::from(read_u16(data, 56)?);

        if phentsize != PROGRAM_HEADER_SIZE {
            return Err("kernel ELF has unexpected program header size");
        }

        let ph_size = phentsize
            .checked_mul(phnum)
            .ok_or("kernel ELF program header table overflow")?;
        checked_range(data.len(), phoff, ph_size)?;

        let segments = ProgramHeaders {
            data,
            offset: phoff,
            remaining: phnum,
        };
        validate_entry(entry, segments)?;

        Ok(Self {
            entry,
            machine,
            segments,
        })
    }

    pub fn machine(&self) -> Machine {
        self.machine
    }

    /// The version of the boot information that the kernel takes, if its file
    /// says so.
    pub fn boot_version(&self) -> Option<u32> {
        let value = self.note(NOTE_BOOT_VERSION)?;
        Some(u32::from_le_bytes(value.try_into().ok()?))
    }

    /// What the project's note of the type `kind` holds, if the file has one.
    pub fn note(&self, kind: u32) -> Option<&'a [u8]> {
        self.segments.note(&NOTE_NAME, kind)
    }

    /// What tells this kernel from all others, if the file says it.
    pub fn build_id(&self) -> Option<&'a [u8]> {
        self.segments.note(&NOTE_BUILD_ID.0, NOTE_BUILD_ID.1)
    }

    pub fn entry(&self) -> u64 {
        self.entry
    }

    pub fn segments(&self) -> ProgramHeaders<'a> {
        self.segments
    }

    /// The addresses of the pages that the segments cover, with what is
    /// between them. Fails for a file that wants others than a kernel's.
    pub fn span(&self) -> Result<Range<u64>, &'static str> {
        let mut span: Option<Range<u64>> = None;
        for segment in self.segments {
            let pages = segment?.pages()?;
            span = Some(match span {
                Some(span) => span.start.min(pages.start)..span.end.max(pages.end),
                None => pages,
            });
        }
        span.filter(|span| !span.is_empty())
            .ok_or("kernel ELF has nothing to load")
    }
}

/// Where in the file the data of the last segment to load ends, or `None` if
/// the program headers are not all in `head`, the start of the file.
pub fn segments_end(head: &[u8]) -> Option<usize> {
    let start = to_usize(read_u64(head, 32)).ok()?;
    let count = usize::from(read_u16(head, 56).ok()?);
    let len = count.checked_mul(PROGRAM_HEADER_SIZE)?;
    let headers = head.get(start..start.checked_add(len)?)?;
    let mut last = 0;
    for header in headers.as_chunks::<PROGRAM_HEADER_SIZE>().0 {
        if read_u32(header, 0).ok()? == PT_LOAD {
            let offset = to_usize(read_u64(header, 8)).ok()?;
            let len = to_usize(read_u64(header, 32)).ok()?;
            last = last.max(offset.checked_add(len)?);
        }
    }
    Some(last)
}

#[derive(Clone, Copy)]
pub struct ProgramHeaders<'a> {
    data: &'a [u8],
    offset: usize,
    remaining: usize,
}

impl<'a> ProgramHeaders<'a> {
    fn note(&self, name: &[u8], kind: u32) -> Option<&'a [u8]> {
        let headers = &self.data[self.offset..][..self.remaining * PROGRAM_HEADER_SIZE];
        let headers = headers.as_chunks::<PROGRAM_HEADER_SIZE>().0;
        headers.iter().find_map(|header| {
            if read_u32(header, 0).ok()? != PT_NOTE {
                return None;
            }
            let start = to_usize(read_u64(header, 8)).ok()?;
            let len = to_usize(read_u64(header, 32)).ok()?;
            note_in(self.data.get(start..start.checked_add(len)?)?, name, kind)
        })
    }
}

/// The build ID among `notes`, such as those of the running kernel.
pub fn build_id(notes: &[u8]) -> Option<&[u8]> {
    note_in(notes, &NOTE_BUILD_ID.0, NOTE_BUILD_ID.1)
}

/// Looks for the note with the name `whose` and the type `wanted` among `notes`.
fn note_in<'a>(mut notes: &'a [u8], whose: &[u8], wanted: u32) -> Option<&'a [u8]> {
    loop {
        let name_len = read_u32(notes, 0).ok()? as usize;
        let value_len = read_u32(notes, 4).ok()? as usize;
        let kind = read_u32(notes, 8).ok()?;
        let value = 12usize.checked_add(name_len.checked_next_multiple_of(4)?)?;
        let next = value.checked_add(value_len.checked_next_multiple_of(4)?)?;
        let name = notes.get(12..12 + name_len)?;
        if name == whose && kind == wanted {
            return notes.get(value..value.checked_add(value_len)?);
        }
        notes = notes.get(next..)?;
    }
}

impl<'a> Iterator for ProgramHeaders<'a> {
    type Item = Result<LoadSegment<'a>, &'static str>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining > 0 {
            let offset = self.offset;
            self.offset = self.offset.checked_add(PROGRAM_HEADER_SIZE)?;
            self.remaining -= 1;

            let header = &self.data[offset..offset + PROGRAM_HEADER_SIZE];
            let segment_type = match read_u32(header, 0) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            if segment_type != PT_LOAD {
                continue;
            }

            let flags = match read_u32(header, 4) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            let file_offset = match read_u64(header, 8).and_then(to_usize_u64) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            let virtual_address = match read_u64(header, 16) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            let file_size = match read_u64(header, 32).and_then(to_usize_u64) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };
            let memory_size = match read_u64(header, 40).and_then(to_usize_u64) {
                Ok(value) => value,
                Err(err) => return Some(Err(err)),
            };

            if memory_size < file_size {
                return Some(Err("kernel ELF segment memsz is smaller than filesz"));
            }
            if let Err(err) = checked_range(self.data.len(), file_offset, file_size) {
                return Some(Err(err));
            }

            let file_data = &self.data[file_offset..file_offset + file_size];

            return Some(Ok(LoadSegment {
                virtual_address,
                file_data,
                memory_size,
                writable: flags & PF_W != 0,
                executable: flags & PF_X != 0,
            }));
        }

        None
    }
}

pub struct LoadSegment<'a> {
    virtual_address: u64,
    file_data: &'a [u8],
    memory_size: usize,
    writable: bool,
    executable: bool,
}

impl<'a> LoadSegment<'a> {
    pub fn virtual_address(&self) -> u64 {
        self.virtual_address
    }

    pub fn file_data(&self) -> &'a [u8] {
        self.file_data
    }

    pub fn memory_size(&self) -> usize {
        self.memory_size
    }

    /// The addresses of the pages it covers.
    pub fn pages(&self) -> Result<Range<u64>, &'static str> {
        let start = self.virtual_address & !(PAGE_SIZE - 1);
        let end = self
            .virtual_address
            .checked_add(self.memory_size as u64)
            .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
            .filter(|&end| start >= KERNEL_IMAGE_BASE && end <= KERNEL_IMAGE_END)
            .ok_or("kernel ELF segment is not at a kernel's address")?;
        Ok(start..end)
    }

    pub fn contains_address(&self, address: u64) -> bool {
        let Ok(memory_size) = u64::try_from(self.memory_size) else {
            return false;
        };
        let Some(end) = self.virtual_address.checked_add(memory_size) else {
            return false;
        };

        self.virtual_address <= address && address < end
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    pub fn is_executable(&self) -> bool {
        self.executable
    }
}

fn validate_entry(entry: u64, segments: ProgramHeaders<'_>) -> Result<(), &'static str> {
    for segment in segments {
        let segment = segment?;
        if segment.contains_address(entry) && segment.is_executable() {
            return Ok(());
        }
    }

    Err("kernel ELF entry is not inside an executable PT_LOAD segment")
}

fn checked_range(len: usize, offset: usize, size: usize) -> Result<(), &'static str> {
    let end = offset
        .checked_add(size)
        .ok_or("kernel ELF range overflow")?;
    if end > len {
        return Err("kernel ELF range exceeds file size");
    }
    Ok(())
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, &'static str> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or("kernel ELF header is truncated")?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, &'static str> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or("kernel ELF header is truncated")?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, &'static str> {
    let bytes = data
        .get(offset..offset + 8)
        .ok_or("kernel ELF header is truncated")?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn to_usize(value: Result<u64, &'static str>) -> Result<usize, &'static str> {
    value.and_then(to_usize_u64)
}

fn to_usize_u64(value: u64) -> Result<usize, &'static str> {
    usize::try_from(value).map_err(|_| "kernel ELF value does not fit usize")
}

#[cfg(test)]
mod tests {
    use core::mem::transmute;
    use std::{vec, vec::Vec};

    use super::*;

    const TEXT: u64 = KERNEL_IMAGE_BASE;
    const DATA: u64 = KERNEL_IMAGE_BASE + 0x3000;

    struct Header {
        kind: u32,
        flags: u32,
        offset: u64,
        virt: u64,
        file_size: u64,
        memory_size: u64,
    }

    /// A file with `headers`, and 0x100 bytes that count up behind them.
    fn file(headers: &[Header]) -> Vec<u8> {
        let mut file = vec![0; ELF_HEADER_SIZE];
        file[..4].copy_from_slice(ELF_MAGIC);
        file[4] = ELF_CLASS_64;
        file[5] = ELF_DATA_LE;
        file[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        file[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        file[24..32].copy_from_slice(&(TEXT + 0x10).to_le_bytes());
        file[32..40].copy_from_slice(&(ELF_HEADER_SIZE as u64).to_le_bytes());
        file[54..56].copy_from_slice(&(PROGRAM_HEADER_SIZE as u16).to_le_bytes());
        file[56..58].copy_from_slice(&(headers.len() as u16).to_le_bytes());
        for header in headers {
            file.extend(header.kind.to_le_bytes());
            file.extend(header.flags.to_le_bytes());
            for word in [
                header.offset,
                header.virt,
                0,
                header.file_size,
                header.memory_size,
                PAGE_SIZE,
            ] {
                file.extend(word.to_le_bytes());
            }
        }
        file.extend(0..=0xffu8);
        file
    }

    fn load(flags: u32, virt: u64, file_size: u64, memory_size: u64) -> Header {
        Header {
            kind: PT_LOAD,
            flags,
            offset: 0x100,
            virt,
            file_size,
            memory_size,
        }
    }

    #[test]
    fn reads_segments() {
        let file = file(&[
            load(PF_X, TEXT, 0x20, 0x20),
            load(PF_W, DATA + 8, 0x10, 0x1000),
        ]);
        let image = KernelImage::parse(&file).unwrap();
        assert_eq!(image.entry(), TEXT + 0x10);
        assert_eq!(image.machine(), Machine::Aarch64);
        assert_eq!(image.boot_version(), None);
        assert_eq!(image.span(), Ok(TEXT..DATA + 0x2000));
        let data = image.segments().nth(1).unwrap().unwrap();
        assert!(data.is_writable() && !data.is_executable());
        assert_eq!(data.pages(), Ok(DATA..DATA + 0x2000));
        assert_eq!(data.file_data(), &file[0x100..0x110]);
        assert_eq!(segments_end(&file[..0x100]), Some(0x120));
        assert_eq!(segments_end(&file[..0x80]), None);
    }

    #[test]
    fn refuses_what_no_kernel_is() {
        let good = file(&[load(PF_X, TEXT, 0x20, 0x20)]);
        assert!(KernelImage::parse(&good).is_ok());
        for (at, byte) in [(0, 0), (4, 1), (5, 2), (16, 3), (18, 40), (54, 1), (57, 1)] {
            let mut bad = good.clone();
            bad[at] = byte;
            assert!(KernelImage::parse(&bad).is_err(), "byte {at}");
        }
        for len in [0, 40, 100] {
            assert!(KernelImage::parse(&good[..len]).is_err(), "{len} bytes");
        }
        // The entry is in no code, and a segment ends past the file.
        assert!(KernelImage::parse(&file(&[load(PF_W, TEXT, 0x20, 0x20)])).is_err());
        assert!(KernelImage::parse(&file(&[load(PF_X, TEXT, 0x400, 0x400)])).is_err());
        assert!(KernelImage::parse(&file(&[load(PF_X, TEXT, 0x20, 0x10)])).is_err());
    }

    #[test]
    fn refuses_addresses_of_others() {
        for (virt, len) in [
            (0x1000, 0x20),
            (KERNEL_IMAGE_BASE - 1, 0x20),
            (DATA, KERNEL_IMAGE_END - DATA + 1),
            (DATA, u64::MAX),
        ] {
            let file = file(&[load(PF_X, TEXT, 0x20, 0x20), load(PF_W, virt, 0, len)]);
            let image = KernelImage::parse(&file).unwrap();
            assert!(image.span().is_err(), "{len:#x} bytes at {virt:#x}");
        }
    }

    #[test]
    fn finds_the_note() {
        let mut file = file(&[
            load(PF_X, TEXT, 0x20, 0x20),
            Header {
                kind: PT_NOTE,
                flags: 0,
                offset: 0x200,
                virt: 0,
                file_size: 0x28 + 4,
                memory_size: 0,
            },
        ]);
        file.resize(0x200, 0);
        // Another's note, whose name and value end between words.
        for word in [3u32, 5, 1] {
            file.extend(word.to_le_bytes());
        }
        file.extend(b"GN\0\0value\0\0\0");
        let first = file.len();
        for word in [8u32, 4, NOTE_BOOT_VERSION] {
            file.extend(word.to_le_bytes());
        }
        file.extend(NOTE_NAME);
        file.extend(77u32.to_le_bytes());
        let len = (file.len() - 0x200) as u64;
        let size = ELF_HEADER_SIZE + PROGRAM_HEADER_SIZE + 32;
        let version = |file: &[u8]| KernelImage::parse(file).unwrap().boot_version();
        file[size..size + 8].copy_from_slice(&len.to_le_bytes());
        assert_eq!(version(&file), Some(77));
        assert_eq!(KernelImage::parse(&file).unwrap().build_id(), None);
        file[size..size + 8].copy_from_slice(&(len - 1).to_le_bytes());
        assert_eq!(version(&file), None);
        file[size..size + 8].copy_from_slice(&len.to_le_bytes());
        file[first + 13] = b'x';
        assert_eq!(version(&file), None);
    }

    #[test]
    fn finds_the_build_id_behind_other_notes() {
        let note = |name: &[u8; 4], kind: u32, value: &[u8]| {
            let words = [4, value.len() as u32, kind].map(u32::to_le_bytes);
            [words.as_flattened(), name, value].concat()
        };
        let mut notes = note(b"GNU\0", 1, b"abcd");
        notes.extend(note(b"Any\0", 3, b"efgh"));
        assert_eq!(build_id(&notes), None);
        notes.extend(note(b"GNU\0", 3, b"0123456789"));
        assert_eq!(build_id(&notes), Some(&b"0123456789"[..]));
        // It ends too early.
        assert_eq!(build_id(&notes[..notes.len() - 1]), None);

        let len = notes.len() as u64;
        let mut file = file(&[
            load(PF_X, TEXT, 0x20, 0x20),
            Header {
                kind: PT_NOTE,
                flags: 0,
                offset: 0x200,
                virt: 0,
                file_size: len,
                memory_size: len,
            },
        ]);
        file.resize(0x200, 0);
        file.extend(notes);
        let image = KernelImage::parse(&file).unwrap();
        assert_eq!(image.build_id(), Some(&b"0123456789"[..]));
        assert_eq!(image.boot_version(), None);
    }

    #[test]
    fn the_note_is_laid_out_as_elf_has_it() {
        // SAFETY: notes are words and bytes without gaps.
        let (first, second) = unsafe {
            (
                transmute::<Note<[u32; 2]>, [u8; 28]>(Note::new(NOTE_HANDOVER, [1u32, 2])),
                transmute::<Note<u32>, [u8; 24]>(Note::new(NOTE_BOOT_VERSION, 7u32)),
            )
        };
        let notes = [&first[..], &second[..]].concat();
        assert_eq!(
            note_in(&notes, &NOTE_NAME, NOTE_HANDOVER),
            Some(&first[20..])
        );
        assert_eq!(
            note_in(&notes, &NOTE_NAME, NOTE_BOOT_VERSION),
            Some(&second[20..])
        );
        assert_eq!(note_in(&notes, &NOTE_NAME, NOTE_SETTINGS), None);
    }
}
