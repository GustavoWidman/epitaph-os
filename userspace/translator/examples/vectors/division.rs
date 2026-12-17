//! Compare all integer division widths with native execution and with
//! the checked double-width operation used by standalone blocks.

use super::{Arch, Case, Exit, Random, HOST, SEED};
use translate::{translate, Features};

pub(super) fn check() {
    let mut rng = Random(SEED ^ 0xd171de);
    for bits in [8, 16, 32, 64] {
        for signed in [false, true] {
            for n in 0..128 {
                let mut c = Case::generate(Arch::X86, &mut rng, 0);
                c.bytes.clear();
                c.auxiliary = true;
                if bits == 64 {
                    c.bytes.push(0x48);
                } else if bits == 16 {
                    c.bytes.push(0x66);
                }
                c.bytes.push(if bits == 8 { 0xf6 } else { 0xf7 });
                let op = if signed { 0x38 } else { 0x30 };
                let mask = u64::MAX >> (64 - bits);
                let low = c.before.r[0];
                if bits == 8 {
                    c.before.r[0] = (low & !0xffff)
                        | if signed {
                            low as i8 as i16 as u16 as u64
                        } else {
                            low & mask
                        };
                } else if n % 5 != 0 {
                    let high = if signed && low & (1 << (bits - 1)) != 0 {
                        mask
                    } else {
                        0
                    };
                    c.before.r[2] = (c.before.r[2] & !mask) | high;
                }
                let divisor = if n == 0 || n == 1 && signed {
                    c.bytes.push(0xc1 | op);
                    c.before.r[1] = if n == 0 { 0 } else { mask };
                    if n == 1 {
                        c.before.r[0] = if bits == 8 { 0xff80 } else { 1 << (bits - 1) };
                        c.before.r[2] = mask;
                    }
                    c.before.r[1]
                } else if bits == 8 && n % 5 == 0 {
                    c.bytes.push(0xc4 | op); // AH aliases the high dividend byte.
                    c.before.r[0] >> 8
                } else if n % 3 == 0 {
                    let offset = (rng.next() as usize % c.memory.len()) * 8;
                    c.bytes.extend([op | 0x46, offset as u8]);
                    c.memory[offset / 8]
                } else {
                    let r = (rng.next() & 3) as u8;
                    c.bytes.push(0xc0 | op | r);
                    c.before.r[usize::from(r)]
                };
                let block = translate(Arch::X86, HOST, Features::default(), 0, &c.bytes).unwrap();
                let Exit::Divide(div) = block.exit else {
                    unreachable!()
                };
                let mut standalone = c.before.clone();
                standalone.divisor = divisor & mask;
                let valid = div.complete(&mut standalone).is_some();
                if valid {
                    c.verify_flags(&(standalone.clone(), c.memory), &[0, 1, 2, 3, 4, 5]);
                } else {
                    assert_eq!(standalone.r, c.before.r);
                    assert_eq!(standalone.pc, 0);
                }
                // DIV and IDIV leave all six arithmetic flags undefined.
                // The pending divisor is internal dispatcher storage.
                let normalize = |(mut state, data): (translate::State, [u64; super::MEMORY])| {
                    state.flags[..6].fill(0);
                    state.divisor = 0;
                    (state, data)
                };
                let expected = normalize((standalone, c.memory));
                let mut cache = super::dispatch::Cache::default();
                let u = translate::unit(Arch::X86, HOST, super::host::features(), 0, 0, |pc| {
                    c.bytes.get(pc as usize..)
                })
                .unwrap();
                let index = cache.insert(0, u).unwrap();
                let mut state = c.before.clone();
                // SAFETY: The single test thread owns the mapped DATA page.
                // No references to the page survive the generated call.
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        c.memory.as_ptr(),
                        super::DATA as *mut u64,
                        super::MEMORY,
                    )
                };
                // Nonzero overflow traps directly at DIV on x86.
                #[cfg(target_arch = "x86_64")]
                if !valid && divisor & mask != 0 {
                    let frame = super::fault::divide::run(&c.before, 0, || {
                        cache.enter(index, &mut state);
                    });
                    state.r = frame.registers;
                    state.pc = frame.pc;
                    c.divide_error(&state);
                    continue;
                }
                let result = cache.enter(index, &mut state);
                if let Exit::Divide(slow) = result {
                    assert_eq!(state.pc, 0);
                    assert_eq!(state.r, c.before.r);
                    assert_eq!(slow.complete(&mut state).is_some(), valid);
                    if !valid {
                        c.divide_error(&state);
                    }
                } else {
                    assert!(valid);
                    assert_eq!(result, Exit::Indirect);
                }
                assert_eq!(normalize((state, c.memory)), expected, "{:02x?}", c.bytes);
            }
        }
    }
}
