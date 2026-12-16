//! Run a static guest on the other architecture or the same one.

mod cache;
mod calls;
mod elf;
mod fault;
mod host;
mod memory;

use abi::Personality;
use memory::{Arena, Text};
use std::collections::{BTreeSet, HashMap};
use std::io::{Error, Result};
use std::time::{Duration, Instant};
use translate::{unit, Arch, Exit};

#[cfg(target_arch = "x86_64")]
const HOST: Arch = Arch::X86;
#[cfg(target_arch = "aarch64")]
const HOST: Arch = Arch::Arm;
const MAX_BLOCKS: usize = 8192;
const SIGILL: i32 = 4;
const SIGFPE: i32 = 8;
const SIGSEGV: i32 = 11;

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let path = args
        .first()
        .ok_or_else(|| Error::other("usage: translator <program> <arguments>..."))?;
    let file = std::fs::read(path)?;
    let mut arena = Arena::new();
    fault::install()?;
    let mut image = elf::Image::load(&file, &args, &mut arena)?;
    let guest = match image.abi {
        Personality::LinuxX86_64 => Arch::X86,
        Personality::LinuxAarch64 => Arch::Arm,
    };
    let features = host::features();
    let mut cache = HashMap::<u64, Text>::new();
    let mut stops = vec![Exit::Indirect];
    let mut seen = BTreeSet::new();
    let profile = std::env::var_os("EPITAPH_TRANSLATE_PROFILE").is_some();
    let compile_only = std::env::var_os("EPITAPH_TRANSLATE_COMPILE_TIME").is_some();
    let mut blocks = 0u64;
    let mut misses = 0;
    let mut execution = Duration::ZERO;
    let mut compilation = Duration::ZERO;
    let start = Instant::now();
    loop {
        let pc = image.state.pc;
        if cache.len() >= MAX_BLOCKS {
            cache.clear();
            stops.truncate(1)
        }
        let text = match cache.entry(pc) {
            std::collections::hash_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::hash_map::Entry::Vacant(entry) => {
                let begin = (profile || compile_only).then(Instant::now);
                let Some(bytes) = image.at(pc) else {
                    eprintln!("translator: instruction fetch at {pc:#x}");
                    memory::fault(SIGSEGV)
                };
                let block = unit(guest, HOST, features, pc, stops.len() - 1, |p| image.at(p))
                    .unwrap_or_else(|_| {
                        let n = bytes.len().min(if guest == Arch::Arm { 4 } else { 15 });
                        eprintln!(
                            "translator: illegal instruction at {pc:#x}: {:02x?}",
                            &bytes[..n]
                        );
                        memory::fault(SIGILL)
                    });
                stops.extend_from_slice(&block.stops);
                let text = entry.insert(Text::new(block.text)?);
                if let Some(begin) = begin {
                    compilation += begin.elapsed();
                    misses += 1;
                }
                text
            }
        };
        let begin = profile.then(Instant::now);
        let token = text.enter(&mut image.state, &mut arena);
        if let Some(begin) = begin {
            blocks += 1;
            execution += begin.elapsed();
        }
        if let Exit::Divide(division) = stops[token] {
            if division.complete(&mut image.state).is_none() {
                eprintln!("translator: divide error at {:#x}", image.state.pc);
                memory::fault(SIGFPE)
            }
        } else if stops[token] == Exit::Trap {
            if profile || compile_only {
                let nr = image.state.r[if guest == Arch::Arm { 8 } else { 0 }];
                if matches!(
                    image.abi.sysno(nr as u32),
                    Some(abi::Sysno::exit | abi::Sysno::exit_group)
                ) {
                    if compile_only {
                        eprintln!("compile_us={}", compilation.as_micros());
                    } else {
                        let total = start.elapsed();
                        let other = total.saturating_sub(execution + compilation);
                        eprintln!("blocks={blocks} misses={misses} compile_us={} code_us={} dispatch_and_clock_us={}",compilation.as_micros(),execution.as_micros(),other.as_micros())
                    }
                }
            }
            calls::handle(image.abi, &mut image.state, &mut arena, &mut seen)
        }
    }
}
