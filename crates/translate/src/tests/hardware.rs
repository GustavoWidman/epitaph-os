//! The same register inputs drive the decoder, interpreter and host CPU.
use super::*;
use arm_host::INVENTORY;

#[test]
fn arm_inventory() {
    for &(word, name) in INVENTORY {
        for host in [Arm, X86] {
            assert!(
                translate(Arm, host, Features::default(), 0, &word.to_le_bytes()).is_ok(),
                "{word:x} {name}"
            );
        }
    }
}

#[cfg(target_arch = "aarch64")]
use arm_host::Registers;

// Primitive IR arithmetic uses the selected FPCR. Integer expressions
// for classification, payloads, conversions and flags run in Cpu::step.
#[cfg(target_arch = "aarch64")]
pub(super) fn arithmetic(op: Op, x: u64, y: u64, fpcr: u64, status: &mut u64) -> Option<u64> {
    use crate::simd::{Float::*, Sse};
    let word = match op {
        Op::Float(op, bits) => {
            let base = match op {
                Add => 0x1e222820,
                Sub => 0x1e223820,
                Mul => 0x1e220820,
                Div => 0x1e221820,
                Sqrt => 0x1e21c040,
            };
            base | (u32::from(bits == 64) << 22)
        }
        Op::SignedFloat(bits) => 0x9e220020 | (u32::from(bits == 64) << 22),
        Op::Sse(Sse::Precision, bits) => {
            if bits == 64 {
                0x1e624020
            } else {
                0x1e22c020
            }
        }
        _ => return None,
    };
    let mut r = Registers {
        fpcr,
        ..Default::default()
    };
    r.r[1] = x;
    r.v[1][0] = x;
    r.v[2][0] = y;
    r.execute(word);
    *status |= r.fpsr;
    Some(r.v[0][0])
}

#[cfg(target_arch = "aarch64")]
fn interpret(word: u32, input: Registers) -> Registers {
    let mut cpu = Cpu::new();
    let first = VECTOR as usize;
    cpu.slots[..32].copy_from_slice(&input.r);
    cpu.slots[first..first + 64].copy_from_slice(input.v.as_flattened());
    cpu.slots[C as usize..=V as usize].copy_from_slice(&input.flags);
    cpu.slots[FPCR as usize] = input.fpcr;
    cpu.slots[FPSR as usize] = input.fpsr;
    let exit = cpu.run(Arm, &word.to_le_bytes()).unwrap();
    let mut out = input;
    out.r.copy_from_slice(&cpu.slots[..32]);
    out.v
        .as_flattened_mut()
        .copy_from_slice(&cpu.slots[first..first + 64]);
    out.flags
        .copy_from_slice(&cpu.slots[C as usize..=V as usize]);
    out.fpcr = cpu.slots[FPCR as usize];
    out.fpsr = cpu.slots[FPSR as usize];
    if let Exit::Fma(op) = exit {
        let mut state = State {
            v: out.v,
            fpcr: out.fpcr,
            fpsr: out.fpsr,
            ..Default::default()
        };
        op.complete(&mut state);
        out.v = state.v;
        out.fpsr = state.fpsr;
    }
    out
}

#[cfg(target_arch = "aarch64")]
#[test]
fn arm_differential() {
    extern crate std;
    use std::fmt::Write;
    let rounds =
        std::env::var("EPITAPH_ARM_ROUNDS").map_or(1, |s| s.parse::<u64>().unwrap().max(1));
    let mut output = std::string::String::new();
    let mut failures = 0;
    for &(word, name) in INVENTORY {
        write!(output, "{word:08x}").unwrap();
        let inputs = (0..16 * rounds)
            .map(|i| Registers::input(word, i))
            .chain(Registers::boundaries(word));
        for (index, input) in inputs.enumerate() {
            let mut native = input;
            native.execute(word);
            if index < 16 || index >= (16 * rounds) as usize {
                write!(output, " {:016x}", native.digest(word.into())).unwrap();
            }
            let got = interpret(word, input);
            if got != native {
                if failures < 16 {
                    std::eprintln!("{word:x} {name} {index}: x0 {:x}/{:x} v0 {:x?}/{:x?} flags {:?}/{:?} fpsr {:x}/{:x} source {:x?}",got.r[0],native.r[0],got.v[0],native.v[0],got.flags,native.flags,got.fpsr,native.fpsr,input.v[1]);
                }
                failures += 1;
            }
        }
        writeln!(output).unwrap();
    }
    if let Some(path) = std::env::var_os("EPITAPH_RECORD_ARM") {
        std::fs::write(path, &output).unwrap();
    } else {
        assert_eq!(output, include_str!("../../../../tests/translate/arm.txt"));
    }
    assert_eq!(failures, 0);
}
