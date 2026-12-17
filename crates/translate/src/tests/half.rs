//! Every half encoding fits in a single-precision significand. Check
//! the widened value as well as the round trip, including NaN payloads.
use super::*;

fn single(bits: u16) -> u32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let fraction = u32::from(bits & 0x3ff);
    let exponent = u32::from(bits >> 10 & 31);
    let magnitude = match exponent {
        0 => (fraction as f32 / 16777216.0).to_bits(),
        31 if fraction == 0 => 0x7f800000,
        31 => 0x7fc00000 | fraction << 13,
        _ => {
            let power = f32::from_bits((exponent + 112) << 23);
            (power * (1.0 + fraction as f32 / 1024.0)).to_bits()
        }
    };
    sign | magnitude
}

#[test]
fn all_half_encodings() {
    let bytes = [
        0xc4, 0xe2, 0x7d, 0x13, 0xc1, // VCVTPH2PS YMM0,XMM1
        0xc4, 0xe3, 0x7d, 0x1d, 0xc2, 0, // VCVTPS2PH XMM2,YMM0,0
    ];
    let (mut block, _) = decode(X86, 0, &bytes).unwrap();
    ir::prune(&mut block);
    let mut cpu = Cpu::new();
    let base = usize::from(VECTOR);
    for first in (0..65536).step_by(8) {
        let half = |i: usize| (first + i) as u16;
        cpu.slots[usize::from(MXCSR)] = 0x9fc0;
        for j in 0..2 {
            cpu.slots[base + 2 + j] =
                (0..4).fold(0, |word, k| word | (u64::from(half(j * 4 + k)) << (k * 16)));
        }
        for i in &block {
            cpu.step(i, true).unwrap();
        }
        let mut invalid = false;
        for j in 0..8 {
            let value = half(j);
            let snan = matches!(value & 0x7fff, 0x7c01..=0x7dff);
            invalid |= snan;
            let wide = cpu.slots[base + 32 * (j / 4) + (j % 4) / 2] >> ((j % 2) * 32);
            let narrow = cpu.slots[base + 4 + j / 4] >> ((j % 4) * 16);
            assert_eq!(wide as u32, single(value), "{value:04x}");
            assert_eq!(
                narrow as u16,
                value | if snan { 0x200 } else { 0 },
                "{value:04x}"
            );
        }
        assert_eq!(cpu.slots[usize::from(MXCSR)], 0x9fc0 | u64::from(invalid));
    }
}

#[test]
fn rounding_to_the_first_normal_half() {
    let mut cpu = Cpu::new();
    cpu.slots[VECTOR as usize] = 0x387fffff;
    cpu.run(X86, &[0xc4, 0xe3, 0x79, 0x1d, 0xc2, 0]).unwrap();
    assert_eq!(cpu.slots[VECTOR as usize + 4], 1024);
    assert_eq!(cpu.slots[MXCSR as usize], 32);
}
