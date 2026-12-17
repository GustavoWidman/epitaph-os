//! Each row pairs an independent decoder opcode with its register and
//! memory forms and an x86 reference checksum.
//! All explicit memory operands use RSI. MMX and x87 results are spilled
//! before returning so they can use the same comparison as integer results.

use super::{dispatch::Cache, integer::sample, x87, Arch, Random, DATA, HOST, SEED};

fn fused(name: &str) -> bool {
    name.starts_with("VEX_Vfm") || name.starts_with("VEX_Vfnm")
}

#[cfg(target_arch = "x86_64")]
fn available(name: &str) -> bool {
    use std::arch::is_x86_feature_detected as has;
    if name.starts_with("VEX_") {
        (!fused(name) || has!("fma"))
            && has!("avx2")
            && has!("f16c")
            && has!("aes")
            && has!("pclmulqdq")
    } else if name.starts_with("Sha") {
        has!("sha")
    } else if name.starts_with("Aes") {
        has!("aes")
    } else if name.starts_with("Pclmul") {
        has!("pclmulqdq")
    } else if name.starts_with("Movbe") {
        has!("movbe")
    } else {
        true
    }
}

pub(super) fn check(record: bool, avx: bool) {
    assert!(!record || HOST == Arch::X86);
    let mut rng = Random(SEED ^ 0x1234);
    let mut cache = Cache::default();
    let mut replayed = 0;
    #[cfg(target_arch = "x86_64")]
    let mut direct = 0;
    let table = if avx {
        include_str!("../../../../tests/translate/avx.txt")
    } else {
        include_str!("../../../../tests/translate/v2.txt")
    };
    if record {
        super::oracle::header();
    }
    for line in table.lines().filter(|line| !line.starts_with('#')) {
        let (encoding, expected) = line.rsplit_once(' ').unwrap();
        let (name, forms) = encoding.split_once(' ').unwrap();
        let mut hash = 0xcbf29ce484222325u64;
        for hex in forms.split_whitespace() {
            let bytes: Vec<_> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            let mask = name.starts_with("Maskmov") || name.starts_with("VEX_Vmaskmovdqu");
            let mmx = name.contains("_mm") || name == "Emms";
            let stack = name.starts_with('F');
            let fx = name.starts_with("Fx");
            let estimate = name.starts_with("Rcp")
                || name.starts_with("Rsqrt")
                || name.starts_with("VEX_Vrcp")
                || name.starts_with("VEX_Vrsqrt");
            let compare = avx && bytes.get(3) == Some(&0xc2);
            for n in 0..if compare { 32 } else { 4 } {
                let mut c = sample(Arch::X86, &mut rng);
                if name.starts_with("Ldmxcsr") || name.starts_with("VEX_Vldmxcsr") {
                    c.memory[0] = (c.memory[0] & 0xe07f) | 0x1f80;
                }
                if name.contains("gather") {
                    // The VSIB form uses RSI + vector register 3.
                    // Keep even an eight-byte element in the test page.
                    for slot in [3, 19] {
                        for word in &mut c.before.v[slot] {
                            *word = if bytes[3] & 1 == 0 {
                                *word & 0x30_0000_0030
                            } else {
                                *word & 0x38
                            };
                        }
                    }
                }
                if fused(name) {
                    c.before.mxcsr.0 |= u64::from(n) << 13;
                }
                if estimate {
                    c.before.mxcsr.0 |= 0x8040;
                }
                if mask {
                    c.before.r[7] = DATA as u64 + 32;
                }
                if name.starts_with("Cmpxchg") && n % 2 == 0 {
                    c.before.r[0] = c.memory[0];
                    c.before.r[2] = c.memory[1];
                    if name.starts_with("Cmpxchg8") {
                        c.before.r[2] = c.memory[0] >> 32;
                    }
                }
                if mmx {
                    c.bytes
                        .extend([0xdb, 0xe3, 0x0f, 0x6f, 0x06, 0x0f, 0x6f, 0x4e, 8]);
                } else if stack {
                    // FNINIT and two FILD m64, with exact integer inputs.
                    c.bytes.extend([0xdb, 0xe3, 0xdf, 0x6e, 8, 0xdf, 0x6e, 16]);
                }
                if fx {
                    // Round-trip via a separate, aligned 512-byte save area.
                    // Reserved bytes and the CPU instruction pointer vary.
                    let prefix = if name.contains("64") {
                        &[0x48][..]
                    } else {
                        &[]
                    };
                    c.bytes.extend(prefix);
                    c.bytes
                        .extend([0x0f, 0xae, 0x46, 64, 0xdb, 0xe3, 0x66, 0x0f, 0xef, 0xc0]);
                    c.bytes.extend(prefix);
                    c.bytes.extend([0x0f, 0xae, 0x4e, 64]);
                } else {
                    c.bytes.extend(&bytes);
                    if compare {
                        *c.bytes.last_mut().unwrap() = n;
                    }
                }
                if mmx {
                    c.bytes
                        .extend([0x0f, 0x7f, 0x46, 48, 0x0f, 0x7f, 0x4e, 56, 0x0f, 0x77]);
                } else if stack {
                    c.bytes.extend([0xdb, 0x7e, 32, 0xdb, 0xe3]); // FSTP m80, FNINIT
                }
                let (s, data) = if mmx || stack || fused(name) {
                    x87::translated(&c, &mut cache)
                } else {
                    c.execute(false)
                };
                assert_eq!(s.pc, c.bytes.len() as u64);
                #[cfg(target_arch = "x86_64")]
                let (s, data) = if available(name) {
                    if mask {
                        c.bytes.splice(..0, [0x57, 0x48, 0x8d, 0x7e, 32]);
                        c.bytes.push(0x5f);
                    }
                    if avx {
                        wrap_ymm(&mut c.bytes);
                    }
                    let (native, output) = c.execute(true);
                    if record {
                        // Record the hardware even when the translation differs.
                        if s.r != native.r
                            || s.flags != native.flags
                            || s.v != native.v
                            || s.mxcsr != native.mxcsr
                            || data != output
                        {
                            eprintln!("translation differs: {name} {hex} {n}");
                        }
                    } else {
                        assert_eq!(s.r, native.r, "{line}");
                        assert_eq!(s.flags, native.flags, "{line}");
                        assert_eq!(s.v, native.v, "{line}");
                        let expected = if name.starts_with("VEX_Vcvtph2ps") {
                            half_status(&c, &bytes, s.mxcsr)
                        } else {
                            s.mxcsr
                        };
                        assert_eq!(expected, native.mxcsr, "{line}");
                        assert_eq!(data, output, "{line}");
                    }
                    direct += 1;
                    if record {
                        (native, output)
                    } else {
                        (s, data)
                    }
                } else {
                    (s, data)
                };
                // Estimates have implementation-dependent low bits. Their
                // bounds and special values are checked in the MXCSR suite.
                let mut vectors = s.v;
                if estimate {
                    vectors[0] = [0; 2];
                    if avx {
                        vectors[16] = [0; 2];
                    }
                }
                for value in
                    s.r.into_iter()
                        .chain(s.flags)
                        .chain(vectors.into_iter().flatten())
                        .chain(data)
                        .chain([s.mxcsr.0])
                {
                    hash = (hash ^ value).wrapping_mul(0x100000001b3);
                }
                replayed += 1;
            }
        }
        if record {
            #[cfg(target_arch = "x86_64")]
            assert!(available(name), "missing CPU feature for {name}");
            println!("{encoding} {hash:016x}");
        } else {
            assert_eq!(
                hash,
                u64::from_str_radix(expected, 16).unwrap(),
                "{encoding}"
            );
        }
    }
    if !record {
        println!("{HOST:?} checked {replayed} inventory cases against recorded checksums");
        #[cfg(target_arch = "x86_64")]
        println!("Compared {direct} cases with native execution");
    }
}

/// The native wrapper loads XMM0..7 and leaves RDI pointing at State.
/// Supply the other low registers and all upper lanes with VINSERTF128.
/// VEXTRACTF128 stores them before VZEROUPPER returns to the Rust ABI.
#[cfg(target_arch = "x86_64")]
pub(super) fn wrap_ymm(bytes: &mut Vec<u8>) {
    let instruction = std::mem::take(bytes);
    for load in [true, false] {
        if !load {
            bytes.extend(&instruction);
        }
        for n in 0..16u8 {
            let offset = std::mem::offset_of!(translate::State, v) as u32 + 16 * u32::from(n);
            let operand = 0x87 | (n & 7) << 3;
            let prefix = 0xe3 ^ ((n & 8) << 4);
            let low = [0xf3, 0x44, 0x0f, if load { 0x6f } else { 0x7f }, operand];
            if load && n >= 8 {
                bytes.extend(low);
                bytes.extend(offset.to_le_bytes());
            }
            let (control, op) = if load {
                (((!n & 15) << 3) | 5, 0x18)
            } else {
                (0x7d, 0x19)
            };
            bytes.extend([0xc4, prefix, control, op, operand]);
            bytes.extend((offset + 256).to_le_bytes());
            bytes.push(1);
            if !load && n >= 8 {
                bytes.extend(low);
                bytes.extend(offset.to_le_bytes());
            }
        }
    }
    bytes.extend([0xc5, 0xf8, 0x77]);
}

/// Intel SDM volume 2, VCVTPH2PS, specifies no denormal exception.
/// TCG reports one for subnormal half inputs. Check that behavior
/// separately and keep the architectural value in the replay.
#[cfg(target_arch = "x86_64")]
fn half_status(c: &super::Case, bytes: &[u8], mut status: translate::Mxcsr) -> translate::Mxcsr {
    let leaf = std::arch::x86_64::__cpuid(0x4000_0000);
    let tcg = u32::from_le_bytes(*b"TCGT");
    if leaf.ebx == tcg {
        let words = if bytes[4] == 0xc1 {
            &c.before.v[1][..]
        } else {
            &c.memory[..2]
        };
        let count = if bytes[2] & 4 != 0 { 2 } else { 1 };
        if words[..count]
            .iter()
            .any(|word| (0..4).any(|n| matches!((word >> (n * 16)) & 0x7fff, 1..=1023)))
        {
            status.0 |= 2;
        }
    }
    status
}
