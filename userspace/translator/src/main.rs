//! Run a static guest on the other architecture or the same one.

mod cache;
mod calls;
mod dispatch;
mod elf;
mod fault;
mod host;
mod memory;
mod ordering;
#[cfg(feature = "profile")]
mod profile;

use abi::Personality;
use memory::Arena;
use std::collections::BTreeSet;
use std::io::{Error, Result};
use std::time::{Duration, Instant};
use translate::{tiered_unit, Arch, Exit, Tier};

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
    let ordered = std::env::var_os("EPITAPH_TRANSLATE_ORDERED").is_some();
    #[cfg(feature = "profile")]
    let mut report = profile::Report::default();
    let mut translations = ordering::Translations::fresh(guest, HOST, ordered);
    let tiered = std::env::var_os("EPITAPH_TRANSLATE_EAGER").is_none();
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
        let features = translations.features();
        let cache = &mut translations.cache;
        if cache.len() >= MAX_BLOCKS {
            cache.flush()
        }
        let index = match cache.get(pc) {
            Some(index) => index,
            None => {
                let begin = (profile || compile_only).then(Instant::now);
                let Some(bytes) = image.at(pc) else {
                    eprintln!("translator: instruction fetch at {pc:#x}");
                    memory::fault(SIGSEGV)
                };
                let visits = |target| cache.visits(target);
                let tier = if !tiered {
                    Tier::Eager
                } else if visits(pc) == 0 {
                    Tier::Cold
                } else {
                    Tier::Hot(&visits)
                };
                let block = tiered_unit(guest, HOST, features, pc, cache.base(), tier, |p| {
                    image.at(p)
                })
                .unwrap_or_else(|_| {
                    let n = bytes.len().min(if guest == Arch::Arm { 4 } else { 15 });
                    eprintln!(
                        "translator: illegal instruction at {pc:#x}: {:02x?}",
                        &bytes[..n]
                    );
                    memory::fault(SIGILL)
                });
                #[cfg(feature = "profile")]
                let block = report.install(pc, block);
                let text = cache.insert(pc, block)?;
                if let Some(begin) = begin {
                    compilation += begin.elapsed();
                    misses += 1;
                }
                text
            }
        };
        let begin = profile.then(Instant::now);
        let exit = cache.enter(index, &mut image.state, &mut arena);
        #[cfg(feature = "profile")]
        report.exit(exit);
        if let Some(begin) = begin {
            blocks += 1;
            execution += begin.elapsed();
        }
        if let Exit::Divide(division) = exit {
            if division.complete(&mut image.state).is_none() {
                eprintln!("translator: divide error at {:#x}", image.state.pc);
                memory::fault(SIGFPE)
            }
        } else if let Exit::Fma(operation) = exit {
            operation.complete(&mut image.state);
        } else if let Exit::X87(operation) = exit {
            operation.complete(&mut image.state);
        } else if exit == Exit::Trap {
            if profile || compile_only || cfg!(feature = "profile") {
                let nr = image.state.r[if guest == Arch::Arm { 8 } else { 0 }];
                if matches!(
                    image.abi.sysno(nr as u32),
                    Some(abi::Sysno::exit | abi::Sysno::exit_group)
                ) {
                    #[cfg(feature = "profile")]
                    report.print(guest, &image);
                    if compile_only {
                        eprintln!("compile_us={}", compilation.as_micros());
                    } else {
                        let total = start.elapsed();
                        let other = total.saturating_sub(execution + compilation);
                        eprintln!("blocks={blocks} misses={misses} compile_us={} code_us={} dispatch_and_clock_us={}",compilation.as_micros(),execution.as_micros(),other.as_micros())
                    }
                }
            }
            calls::handle(
                image.abi,
                &mut image.state,
                &mut arena,
                &mut seen,
                &mut translations,
            )
        }
    }
}
