//! Static ELF64 images. Keep a copy of executable bytes separate from
//! guest data so the decoder never has to dereference a guest pointer.

use crate::memory::{Arena, PAGE, READ, STACK_SIZE, STACK_TOP, WRITE};
use abi::{AuxType as Aux, Personality};
use std::ffi::OsString;
use std::io::{Error, ErrorKind, Result};
use std::os::unix::ffi::OsStrExt;
use translate::State;

const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PIE_BASE: u64 = 64 << 20;
const PT_LOAD: u32 = 1;
const PT_INTERP: u32 = 3;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const HEADER_SIZE: u64 = 56;

fn invalid() -> Error {
    Error::new(ErrorKind::InvalidData, "invalid or unsupported static ELF")
}
fn field<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N]> {
    bytes
        .get(at..)
        .and_then(|s| s.first_chunk())
        .copied()
        .ok_or_else(invalid)
}
fn short(bytes: &[u8], at: usize) -> Result<u16> {
    Ok(u16::from_le_bytes(field(bytes, at)?))
}
fn word(bytes: &[u8], at: usize) -> Result<u32> {
    Ok(u32::from_le_bytes(field(bytes, at)?))
}
fn long(bytes: &[u8], at: usize) -> Result<u64> {
    Ok(u64::from_le_bytes(field(bytes, at)?))
}
fn end(a: u64, len: u64) -> Result<u64> {
    a.checked_add(len).ok_or_else(invalid)
}

pub(crate) struct Image<'a> {
    pub(crate) abi: Personality,
    pub(crate) state: State,
    text: Vec<(u64, &'a [u8])>,
}

impl<'a> Image<'a> {
    pub(crate) fn at(&self, pc: u64) -> Option<&[u8]> {
        self.text.iter().find_map(|&(start, data)| {
            data.get(pc.checked_sub(start)? as usize..)
                .filter(|s| !s.is_empty())
        })
    }

    pub(crate) fn load(file: &'a [u8], args: &[OsString], arena: &mut Arena) -> Result<Self> {
        if !file.starts_with(b"\x7fELF\x02\x01\x01") || short(file, 54)? != HEADER_SIZE as u16 {
            return Err(invalid());
        }
        let abi = Personality::from_elf_machine(short(file, 18)?).ok_or_else(invalid)?;
        let base = match short(file, 16)? {
            ET_EXEC => 0,
            ET_DYN => PIE_BASE,
            _ => return Err(invalid()),
        };
        let pc = end(base, long(file, 24)?)?;
        let offset = long(file, 32)?;
        let count = u64::from(short(file, 56)?);
        let table = end(offset, count * HEADER_SIZE)?;
        let headers = file
            .get(offset as usize..table as usize)
            .ok_or_else(invalid)?;
        let mut phdr = None;
        let mut text = Vec::new();
        let mut last = 0;
        for h in headers.as_chunks::<56>().0 {
            match word(h, 0)? {
                PT_INTERP => return Err(invalid()),
                PT_LOAD => {}
                _ => continue,
            }
            let flags = word(h, 4)?;
            let start = long(h, 8)?;
            let address = end(base, long(h, 16)?)?;
            let size = long(h, 32)?;
            let mem = long(h, 40)?;
            if mem < size
                || address < last
                || address % PAGE != start % PAGE
                || flags & (PF_X | PF_W) == PF_X | PF_W
            {
                return Err(invalid());
            }
            if mem == 0 {
                continue;
            }
            let stop = end(start, size)?;
            let data = file
                .get(start as usize..stop as usize)
                .ok_or_else(invalid)?;
            if start <= offset && table <= stop {
                phdr = Some(end(address, offset - start)?)
            }
            if flags & PF_X != 0 {
                text.push((address, data))
            }
            let mut prot = 0;
            if flags & PF_R != 0 {
                prot |= READ
            }
            if flags & PF_W != 0 {
                prot |= WRITE
            }
            last = end(address, mem)?
                .checked_next_multiple_of(PAGE)
                .ok_or_else(invalid)?;
            arena.segment(address, last, data, prot)?;
        }
        let mut state = State {
            pc,
            ..State::default()
        };
        let sp = match abi {
            Personality::LinuxX86_64 => 4,
            Personality::LinuxAarch64 => 31,
        };
        state.r[sp] = stack(arena, args, phdr.ok_or_else(invalid)?, count, pc, abi)?;
        let image = Self { abi, state, text };
        image.at(pc).ok_or_else(invalid)?;
        Ok(image)
    }
}

fn stack(
    arena: &mut Arena,
    args: &[OsString],
    phdr: u64,
    count: u64,
    pc: u64,
    abi: Personality,
) -> Result<u64> {
    let mut stack = vec![0; STACK_SIZE as usize];
    let mut top = stack.len();
    let mut push = |data: &[u8]| -> Result<u64> {
        top = top.checked_sub(data.len() + 1).ok_or_else(invalid)?;
        stack[top..top + data.len()].copy_from_slice(data);
        Ok(STACK_TOP - STACK_SIZE + top as u64)
    };
    let mut words = vec![args.len() as u64];
    for arg in args {
        words.push(push(arg.as_bytes())?)
    }
    words.push(0);
    for (key, val) in std::env::vars_os() {
        let mut entry = key;
        entry.push("=");
        entry.push(val);
        words.push(push(entry.as_bytes())?)
    }
    words.push(0);
    let mut random = [0; 16];
    crate::memory::entropy(&mut random)?;
    let random = push(&random)?;
    if abi == Personality::LinuxAarch64 {
        const HWCAP_CRC32: u64 = 1 << 7;
        words.extend([Aux::AT_HWCAP.0, HWCAP_CRC32]);
    }
    for (key, value) in [
        (Aux::AT_PHDR, phdr),
        (Aux::AT_PHENT, HEADER_SIZE),
        (Aux::AT_PHNUM, count),
        (Aux::AT_PAGESZ, PAGE),
        (Aux::AT_ENTRY, pc),
        (Aux::AT_RANDOM, random),
        (Aux::AT_EXECFN, words[1]),
        (Aux::AT_NULL, 0),
    ] {
        words.extend([key.0, value])
    }
    top = top.checked_sub(words.len() * 8).ok_or_else(invalid)? & !15;
    for (dst, word) in stack[top..].as_chunks_mut::<8>().0.iter_mut().zip(words) {
        *dst = word.to_le_bytes()
    }
    arena.stack(&stack[top..])?;
    Ok(STACK_TOP - STACK_SIZE + top as u64)
}
