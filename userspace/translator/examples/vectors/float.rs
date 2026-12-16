//! Floating-point predicates and selection operations. The source may
//! alias the destination. Pack single-precision lanes independently.
use super::{float, Arch, Case, Random, HOST, SEED};

pub(super) fn selection() {
    let mut rng = Random(SEED ^ 0x5d5f);
    for prefix in [0, 0x66, 0xf2, 0xf3] {
        let wide = matches!(prefix, 0x66 | 0xf2);
        for op in [0x5d, 0x5f, 0xc2] {
            for n in 0..96 {
                let mut case = Case::generate(Arch::X86, &mut rng, 0);
                case.auxiliary = true;
                case.bytes.clear();
                if prefix != 0 {
                    case.bytes.push(prefix);
                }
                let d = (rng.next() as u8 & 7) << 3;
                case.bytes.extend([0x0f, op]);
                if n & 8 == 0 {
                    case.bytes.push(0xc0 | d | rng.next() as u8 & 7);
                } else {
                    let offset = if prefix == 0xf2 || prefix == 0xf3 {
                        rng.next() as u8 % 56
                    } else {
                        rng.next() as u8 & 48
                    };
                    case.bytes.extend([0x46 | d, offset]);
                }
                if op == 0xc2 {
                    case.bytes.push((rng.next() as u8 & !7) | (n & 7));
                }
                for word in case.before.v[..8]
                    .iter_mut()
                    .flatten()
                    .chain(&mut case.memory)
                {
                    *word = float(&mut rng, wide);
                    if !wide {
                        *word = (*word & 0xffff_ffff) | (float(&mut rng, false) << 32);
                    }
                }
                let actual = case.execute(false);
                if HOST == Arch::X86 {
                    assert_eq!(actual, case.execute(true), "{:02x?}", case.bytes);
                }
            }
        }
    }
}
