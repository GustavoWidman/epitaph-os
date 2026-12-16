//! Run a static guest on the other architecture or the same one.

mod cache;
mod calls;
mod elf;
mod memory;

use abi::Personality;
use memory::{Arena, Text};
use std::collections::{BTreeSet, HashMap};
use std::io::{Error, Result};
use translate::{translate, Arch, Exit, Features};

#[cfg(target_arch = "x86_64")]
const HOST: Arch = Arch::X86;
#[cfg(target_arch = "aarch64")]
const HOST: Arch = Arch::Arm;
const MAX_BLOCKS: usize = 8192;
const SIGILL: i32 = 4;
const SIGSEGV: i32 = 11;

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let path = args
        .first()
        .ok_or_else(|| Error::other("usage: translator <program> <arguments>..."))?;
    let file = std::fs::read(path)?;
    let mut arena = Arena::new()?;
    let mut image = elf::Image::load(&file, &args, &mut arena)?;
    let guest = match image.abi {
        Personality::LinuxX86_64 => Arch::X86,
        Personality::LinuxAarch64 => Arch::Arm,
    };
    let mut cache = HashMap::<u64, Text>::new();
    let mut seen = BTreeSet::new();
    loop {
        let pc = image.state.pc;
        if cache.len() >= MAX_BLOCKS {
            cache.clear()
        }
        let text = match cache.entry(pc) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let Some(bytes) = image.at(pc) else {
                    eprintln!("translator: instruction fetch at {pc:#x}");
                    memory::fault(SIGSEGV)
                };
                let block =
                    translate(guest, HOST, Features::default(), pc, bytes).unwrap_or_else(|_| {
                        let n = bytes.len().min(if guest == Arch::Arm { 4 } else { 15 });
                        eprintln!(
                            "translator: illegal instruction at {pc:#x}: {:02x?}",
                            &bytes[..n]
                        );
                        memory::fault(SIGILL)
                    });
                entry.insert(Text::new(block)?)
            }
        };
        text.enter(&mut image.state, &mut arena);
        if text.block.exit == Exit::Trap {
            calls::handle(image.abi, &mut image.state, &mut arena, &mut seen)
        }
    }
}
