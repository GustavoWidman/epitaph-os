//! Classic BPF programs in the memory of the calling process, and the
//! socket options that attach them.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use bpf::{Instruction, Program, Refused, MAX_INSTRUCTIONS};

use super::{
    inet::{int, read_int},
    net::OptionRoom,
    Result,
};
use crate::{inet::filter::Filter, mm::asked, uaccess};

/// To write, and to read the filter that was attached.
const SO_ATTACH_FILTER: u32 = 26;
const SO_DETACH_FILTER: u32 = 27;
const SO_LOCK_FILTER: u32 = 44;

/// A `struct sock_fprog`: where a program's instructions are.
pub struct Listing {
    count: usize,
    instructions: u64,
}

impl Listing {
    const SIZE: u32 = 16;

    pub fn read(address: u64) -> Result<Listing> {
        let [count, instructions]: [u64; 2] = uaccess::read(address)?;
        let count = usize::from(count as u16);
        if count == 0 || count > MAX_INSTRUCTIONS {
            return Err(Errno::EINVAL);
        }
        Ok(Listing {
            count,
            instructions,
        })
    }

    pub fn instructions(&self) -> Result<Vec<Instruction>> {
        if self.instructions == 0 {
            return Err(Errno::EINVAL);
        }
        let bytes = uaccess::read_vec(self.instructions, self.count * Instruction::SIZE)?;
        let (chunks, _) = bytes.as_chunks();
        asked::list(self.count, chunks.iter().copied().map(Instruction::decode))
    }
}

/// Answers who reads the `SOL_SOCKET` option `name` of a socket with `filter`,
/// if it is about filters.
pub fn option(name: u32, filter: impl FnOnce() -> Filter, room: OptionRoom) -> Option<Result> {
    match name {
        SO_LOCK_FILTER => Some(room.fill(&int(filter().locked().into()))),
        SO_ATTACH_FILTER => Some(tell(&filter(), room)),
        _ => None,
    }
}

/// Writes the program of `filter`. Here the lengths are in instructions, and
/// who has no room for any only asks how many there are.
fn tell(filter: &Filter, room: OptionRoom) -> Result {
    let Some(program) = filter.program() else {
        return room.write(&[], 0);
    };
    let most = room.bytes()?;
    if most == 0 {
        return room.write(&[], program.len());
    }
    if most < program.len() {
        return Err(Errno::EINVAL);
    }
    let bytes = asked::list(
        program.len(),
        program.instructions().map(Instruction::encode),
    )?;
    room.write(bytes.as_flattened(), program.len())
}

/// Sets the `SOL_SOCKET` option `name` on a socket whose filter `change`
/// changes; false if it is not about filters.
pub fn set_option(
    name: u32,
    value: u64,
    length: u32,
    change: impl Fn(&mut dyn FnMut(&mut Filter) -> Result<()>) -> Result<()>,
) -> Result<bool> {
    match name {
        SO_ATTACH_FILTER => {
            if length != Listing::SIZE {
                return Err(Errno::EINVAL);
            }
            let listing = Listing::read(value)?;
            change(&mut |filter| match filter.locked() {
                true => Err(Errno::EPERM),
                false => Ok(()),
            })?;
            let instructions = listing.instructions()?;
            let program = Program::for_packets(&instructions).map_err(|why| match why {
                Refused::NoRoom => Errno::ENOMEM,
                _ => Errno::EINVAL,
            })?;
            let program = Arc::new(program);
            change(&mut |filter| filter.set(Some(program.clone())))?;
        }
        SO_DETACH_FILTER => {
            read_int(value, length)?;
            change(&mut |filter| filter.set(None))?;
        }
        SO_LOCK_FILTER => {
            let locked = read_int(value, length)? != 0;
            change(&mut |filter| filter.lock(locked))?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}
