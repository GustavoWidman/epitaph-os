//! ELF64 executables: the file header, the program headers that matter to
//! a loader, and their segments mapped into an address space.

use alloc::{sync::Arc, vec, vec::Vec};

use abi::{Errno, Personality};

use super::ExecFile;
use crate::mm::{
    user::{AddressSpace, Backing, MemoryObject, Placement, Protection, Sharing, VmaName},
    VirtAddr, PAGE_SIZE, USER_END,
};

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const PT_PHDR: u32 = 6;
const PT_GNU_STACK: u32 = 0x6474_e551;
/// The type of a note named "GNU" that holds the build ID.
const NT_GNU_BUILD_ID: u32 = 3;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
pub(super) const HEADER_SIZE: usize = 64;
pub(super) const PHDR_SIZE: usize = 56;
const PHDRS_MAX: usize = 65536 / PHDR_SIZE;
const PATH_MAX: u64 = 4096;
const PAGE: u64 = PAGE_SIZE as u64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Role {
    /// The executable itself: a PIE loads where the layout says.
    Program,
    /// The `PT_INTERP` interpreter: a PIE loads wherever there is room.
    Interpreter,
    /// What runs a program of another architecture, in a part of the address
    /// space of its own.
    Translator,
}

/// An ELF file mapped into an address space.
pub(super) struct LoadedElf {
    pub personality: Personality,
    /// It says that it makes calls of Epitaph's own, as this kernel has them.
    pub is_native: bool,
    pub entry: VirtAddr,
    /// What it loaded at: the difference between its addresses in memory
    /// and in the file.
    pub bias: u64,
    /// The end of its highest segment, rounded up to a page.
    pub end: VirtAddr,
    pub phdr: VirtAddr,
    pub phnum: usize,
    pub interpreter: Option<Vec<u8>>,
    pub executable_stack: bool,
}

struct ProgramHeader {
    kind: u32,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

/// The ABI of the program that starts with `head`, if it is one for a machine
/// that there are programs of.
pub(super) fn personality_of(head: &[u8]) -> Option<Personality> {
    let head = head.first_chunk::<HEADER_SIZE>()?;
    let is_elf64 = head.starts_with(b"\x7fELF\x02\x01\x01");
    Personality::from_elf_machine(u16_at(head, 18)).filter(|_| is_elf64)
}

pub(super) fn load(
    space: &mut AddressSpace,
    file: &dyn ExecFile,
    path: &[u8],
    personality: Personality,
    role: Role,
) -> Result<LoadedElf, Errno> {
    let mut header = [0u8; HEADER_SIZE];
    read_exact(file, 0, &mut header)?;
    if personality_of(&header) != Some(personality) {
        return Err(Errno::ENOEXEC);
    }
    let kind = u16_at(&header, 16);
    let entry = u64_at(&header, 24);
    let phoff = u64_at(&header, 32);
    let phnum = usize::from(u16_at(&header, 56));
    if usize::from(u16_at(&header, 54)) != PHDR_SIZE || phnum == 0 || phnum > PHDRS_MAX {
        return Err(Errno::ENOEXEC);
    }

    let mut table = vec![0u8; phnum * PHDR_SIZE];
    read_exact(file, phoff, &mut table)?;
    let headers: Vec<ProgramHeader> = table
        .as_chunks::<PHDR_SIZE>()
        .0
        .iter()
        .map(|raw| ProgramHeader {
            kind: u32_at(raw, 0),
            flags: u32_at(raw, 4),
            offset: u64_at(raw, 8),
            vaddr: u64_at(raw, 16),
            filesz: u64_at(raw, 32),
            memsz: u64_at(raw, 40),
            align: u64_at(raw, 48),
        })
        .collect();

    let loads = || {
        headers
            .iter()
            .filter(|ph| ph.kind == PT_LOAD && ph.memsz > 0)
    };
    let mut low = u64::MAX;
    let mut high = 0;
    for ph in loads() {
        let fits_file = ph
            .offset
            .checked_add(ph.filesz)
            .is_some_and(|end| end <= file.size());
        let mem_end = ph
            .vaddr
            .checked_add(ph.memsz)
            .filter(|&end| end <= USER_END);
        // Where a segment without bytes would have them says nothing.
        let is_in_file = fits_file && ph.vaddr % PAGE == ph.offset % PAGE;
        if ph.filesz > ph.memsz || ph.filesz > 0 && !is_in_file {
            return Err(Errno::ENOEXEC);
        }
        low = low.min(page_floor(ph.vaddr));
        high = high.max(page_ceil(mem_end.ok_or(Errno::ENOEXEC)?));
    }
    if low >= high {
        return Err(Errno::ENOEXEC);
    }

    let bias = match (kind, role) {
        (ET_EXEC, _) => 0,
        (ET_DYN, Role::Program) => {
            let align = loads()
                .map(|ph| ph.align)
                .filter(|align| align.is_power_of_two());
            let start = space.layout().program & !(align.max().unwrap_or(PAGE).max(PAGE) - 1);
            start.checked_sub(low).ok_or(Errno::ENOEXEC)?
        }
        (ET_DYN, Role::Interpreter | Role::Translator) => {
            let span = (high - low) as usize;
            let placement = match role {
                Role::Translator => Placement::ForTranslator,
                _ => Placement::Anywhere,
            };
            let base = space.map(
                placement,
                span,
                Protection::NONE,
                Sharing::Private,
                Backing::Anonymous,
                VmaName::Anonymous,
            )?;
            space.unmap(base, span)?;
            base.as_u64() - low
        }
        _ => return Err(Errno::ENOEXEC),
    };
    let is_apart = space.layout().is_of_translator(low + bias);
    if high + bias > USER_END || is_apart != (role == Role::Translator) {
        return Err(Errno::ENOEXEC);
    }
    // The first instruction must be a user address: on x86_64 a
    // non-canonical one would fault in the kernel's return to user mode.
    let entry = entry
        .checked_add(bias)
        .filter(|&entry| entry < USER_END)
        .ok_or(Errno::ENOEXEC)?;

    let name: Arc<[u8]> = Arc::from(path);
    let object = file.memory_object();
    for ph in loads() {
        load_segment(space, file, object.as_ref(), ph, bias, &name)?;
    }

    let phdr = match headers.iter().find(|ph| ph.kind == PT_PHDR) {
        Some(ph) => ph.vaddr,
        None => loads()
            .find(|ph| ph.filesz > 0 && ph.offset <= phoff && phoff < ph.offset + ph.filesz)
            .map_or(0, |ph| ph.vaddr + (phoff - ph.offset)),
    };
    let interpreter = match headers.iter().find(|ph| ph.kind == PT_INTERP) {
        // An interpreter runs without one, whatever it names.
        Some(ph) if role != Role::Interpreter => Some(interpreter_path(file, ph)?),
        _ => None,
    };
    let executable_stack = headers
        .iter()
        .find(|ph| ph.kind == PT_GNU_STACK)
        .is_some_and(|ph| ph.flags & PF_X != 0);

    Ok(LoadedElf {
        personality,
        is_native: is_native(file, &headers),
        entry: VirtAddr::new(entry),
        bias,
        end: VirtAddr::new(high + bias),
        // `PT_PHDR` is unchecked, as on Linux: `AT_PHDR` only reports it.
        phdr: VirtAddr::new(if phdr == 0 {
            0
        } else {
            phdr.wrapping_add(bias)
        }),
        phnum,
        interpreter,
        executable_stack,
    })
}

/// Maps one `PT_LOAD` segment. The pages that hold file bytes, if any do, map
/// the file's own pages when `object` has them and are copies otherwise; the
/// rest of the last of them reads as zeros, and the pages past it are
/// anonymous.
fn load_segment(
    space: &mut AddressSpace,
    file: &dyn ExecFile,
    object: Option<&Arc<dyn MemoryObject>>,
    ph: &ProgramHeader,
    bias: u64,
    name: &Arc<[u8]>,
) -> Result<(), Errno> {
    let start = page_floor(ph.vaddr + bias);
    let end = page_ceil(ph.vaddr + bias + ph.memsz);
    let file_bytes_end = ph.vaddr + bias + ph.filesz;
    let file_pages_end = page_ceil(file_bytes_end);
    let mut protection = Protection::NONE;
    for (flag, right) in [
        (PF_R, Protection::READ),
        (PF_W, Protection::WRITE),
        (PF_X, Protection::EXEC),
    ] {
        if ph.flags & flag != 0 {
            protection = protection.union(right);
        }
    }
    let runs = ph.flags & PF_X != 0;
    let mut map = |from: u64, to: u64, backing: Backing, name: VmaName| {
        space
            .map(
                Placement::Fixed(VirtAddr::new(from)),
                (to - from) as usize,
                protection,
                Sharing::Private,
                backing,
                name,
            )
            .map(drop)
    };

    match object {
        _ if ph.filesz == 0 => map(start, end, Backing::Anonymous, VmaName::Anonymous)?,
        Some(object) => {
            map(
                start,
                file_pages_end,
                Backing::Object {
                    object: object.clone(),
                    first_page: ph.offset / PAGE,
                },
                VmaName::Path(name.clone()),
            )?;
            if end > file_pages_end {
                map(file_pages_end, end, Backing::Anonymous, VmaName::Anonymous)?;
            }
            if ph.memsz > ph.filesz && file_bytes_end < file_pages_end {
                let zeros = vec![0u8; (file_pages_end - file_bytes_end) as usize];
                space.write_ignoring_protection(VirtAddr::new(file_bytes_end), &zeros, runs)?;
            }
        }
        None => {
            map(start, end, Backing::Anonymous, VmaName::Path(name.clone()))?;
            let mut buffer = vec![0u8; PAGE_SIZE];
            let file_end = ph.offset + ph.filesz;
            let mut offset = page_floor(ph.offset);
            let mut at = start;
            while offset < file_end {
                let chunk = &mut buffer[..(file_end - offset).min(PAGE) as usize];
                read_exact(file, offset, chunk)?;
                space.write_ignoring_protection(VirtAddr::new(at), chunk, runs)?;
                offset += chunk.len() as u64;
                at += chunk.len() as u64;
            }
        }
    }
    Ok(())
}

fn interpreter_path(file: &dyn ExecFile, ph: &ProgramHeader) -> Result<Vec<u8>, Errno> {
    if ph.filesz < 2 || ph.filesz > PATH_MAX {
        return Err(Errno::ENOEXEC);
    }
    let mut path = vec![0u8; ph.filesz as usize];
    read_exact(file, ph.offset, &mut path)?;
    if path.pop() != Some(0) {
        return Err(Errno::ENOEXEC);
    }
    // A tool that put a shorter path there may have filled up the rest.
    let len = path.iter().position(|&byte| byte == 0);
    path.truncate(len.unwrap_or(path.len()));
    Ok(path)
}

fn read_exact(file: &dyn ExecFile, offset: u64, buf: &mut [u8]) -> Result<(), Errno> {
    if file.read_at(offset, buf)? == buf.len() {
        Ok(())
    } else {
        Err(Errno::ENOEXEC)
    }
}

/// Whether `file` has the note of a program made for this kernel's calls.
fn is_native(file: &dyn ExecFile, headers: &[ProgramHeader]) -> bool {
    use abi::native::{Note, REVISION};
    headers.iter().filter(|ph| ph.kind == PT_NOTE).any(|ph| {
        let mut data = vec![0; ph.filesz.min(PAGE) as usize];
        let len = file.read_at(ph.offset, &mut data).unwrap_or(0);
        let mut notes = notes(&data[..len], ph.align);
        notes.any(|(name, kind, desc)| {
            name == Note::NAME && kind == Note::KIND && desc == REVISION.to_le_bytes()
        })
    })
}

/// The name, kind and contents of the notes in `data`, which are aligned to
/// `align`.
fn notes(mut data: &[u8], align: u64) -> impl Iterator<Item = (&[u8], u32, &[u8])> {
    let align = if align == 8 { 8 } else { 4 };
    core::iter::from_fn(move || {
        let kind = data.get(..12).map(|head| u32_at(head, 8))?;
        let name_end = 12 + u32_at(data, 0) as usize;
        let start = name_end.next_multiple_of(align);
        let end = start + u32_at(data, 4) as usize;
        let note = (data.get(12..name_end)?, kind, data.get(start..end)?);
        data = data.get(end.next_multiple_of(align)..).unwrap_or_default();
        Some(note)
    })
}

/// The GNU build ID of `file`, if it is an ELF file that has one. The file
/// may never have been a program, so only so much of it is looked at.
pub fn build_id(file: &dyn vfs::Inode) -> Option<Vec<u8>> {
    let mut header = [0; HEADER_SIZE];
    if file.read_at(0, &mut header).ok()? != HEADER_SIZE
        || header[..4] != *b"\x7fELF"
        || !matches!(u16_at(&header, 16), ET_EXEC | ET_DYN)
    {
        return None;
    }
    let (offset, count, stride) = match header[4] {
        1 => (u64::from(u32_at(&header, 28)), u16_at(&header, 44), 32),
        2 => (u64_at(&header, 32), u16_at(&header, 56), PHDR_SIZE),
        _ => return None,
    };
    let mut table = vec![0; stride * usize::from(count.min(256))];
    offset.checked_add(table.len() as u64)?;
    let len = file.read_at(offset, &mut table).ok()?;
    for ph in table[..len].chunks_exact(stride) {
        if u32_at(ph, 0) != PT_NOTE {
            continue;
        }
        let (offset, size, align) = if stride == PHDR_SIZE {
            (u64_at(ph, 8), u64_at(ph, 32), u64_at(ph, 48))
        } else {
            (u64::from(u32_at(ph, 4)), u64::from(u32_at(ph, 16)), 4)
        };
        let mut data = vec![0; size.min(PAGE) as usize];
        offset.checked_add(data.len() as u64)?;
        let len = file.read_at(offset, &mut data).ok()?;
        let id = notes(&data[..len], align).find(|(name, kind, desc)| {
            *name == b"GNU\0" && *kind == NT_GNU_BUILD_ID && (1..=20).contains(&desc.len())
        });
        if let Some((_, _, id)) = id {
            return Some(id.to_vec());
        }
    }
    None
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

const fn page_floor(addr: u64) -> u64 {
    addr & !(PAGE - 1)
}

const fn page_ceil(addr: u64) -> u64 {
    (addr + PAGE - 1) & !(PAGE - 1)
}
