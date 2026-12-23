//! CRC-32C, the checksum of the disk filesystems, on the CPU's instructions
//! where the kernel says that there are any.
#![cfg_attr(not(test), no_std)]

use core::sync::atomic::{AtomicBool, Ordering};

/// Whether CRC-32C may use the CPU's own instructions.
static INSTRUCTIONS: AtomicBool = AtomicBool::new(false);

/// Has CRC-32C use the CPU's instructions from now on: those of the CRC32
/// extension on AArch64, SSE 4.2's `crc32` on x86-64. They take eight bytes
/// at a time, several times as fast as the tables.
///
/// # Safety
///
/// Every CPU that runs [`crc32c`] from now on must have them.
pub unsafe fn use_instructions() {
    INSTRUCTIONS.store(true, Ordering::Relaxed);
}

/// Continues CRC-32C (Castagnoli) over `data` from `crc`, without the
/// initial and final inversion. ext4 seeds with `!0` and stores the register
/// as is, so the standard CRC-32C of `data` is `!crc32c(!0, data)`.
pub fn crc32c(crc: u32, data: &[u8]) -> u32 {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    if INSTRUCTIONS.load(Ordering::Relaxed) {
        // SAFETY: `use_instructions` was told that the CPU has them.
        return unsafe { by_instructions(crc, data) };
    }
    by_tables(crc, data)
}

/// How many bytes each of three parts has that are worked through at once.
/// The instruction takes three cycles on most CPUs, and another can begin in
/// each. A block of 4 KiB has four times three parts of this size and eight
/// words more. Parts of a third of a block are read from places so far apart
/// that some CPUs do not fetch them ahead, and lose more than they gain.
const PART: usize = 336;
/// The same in words.
const PART_WORDS: usize = PART / size_of::<u64>();

/// The words are read from addresses that are multiples of eight. The kernel
/// for AArch64 is built without loads from any other, so the compiler puts a
/// word together from eight bytes where it does not know the address to be
/// one.
///
/// # Safety
///
/// The CPU must have the instructions.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
#[cfg_attr(target_arch = "aarch64", target_feature(enable = "crc"))]
unsafe fn by_instructions(mut crc: u32, data: &[u8]) -> u32 {
    // SAFETY: any eight bytes are a `u64`.
    let (before, words, behind) = unsafe { data.align_to::<u64>() };
    for &byte in before {
        // SAFETY: the caller promised that the CPU has them.
        crc = unsafe { add_byte(crc, byte) };
    }
    let (threes, rest) = words.as_chunks::<{ 3 * PART_WORDS }>();
    for three in threes {
        let (first, others) = three.split_at(PART_WORDS);
        let (second, third) = others.split_at(PART_WORDS);
        let (mut a, mut b, mut c) = (crc, 0, 0);
        for ((x, y), z) in first.iter().zip(second).zip(third) {
            // SAFETY: as above.
            unsafe {
                a = add_word(a, u64::from_le(*x));
                b = add_word(b, u64::from_le(*y));
                c = add_word(c, u64::from_le(*z));
            }
        }
        crc = pass_part(pass_part(a) ^ b) ^ c;
    }
    for word in rest {
        // SAFETY: as above.
        crc = unsafe { add_word(crc, u64::from_le(*word)) };
    }
    for &byte in behind {
        // SAFETY: as above.
        crc = unsafe { add_byte(crc, byte) };
    }
    crc
}

#[cfg(target_arch = "aarch64")]
#[inline]
#[target_feature(enable = "crc")]
unsafe fn add_word(crc: u32, word: u64) -> u32 {
    core::arch::aarch64::__crc32cd(crc, word)
}

#[cfg(target_arch = "aarch64")]
#[inline]
#[target_feature(enable = "crc")]
unsafe fn add_byte(crc: u32, byte: u8) -> u32 {
    core::arch::aarch64::__crc32cb(crc, byte)
}

/// Written as assembly rather than with SSE 4.2 enabled, which would let
/// the compiler use the vector registers that the kernel leaves alone.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn add_word(crc: u32, word: u64) -> u32 {
    let mut wide = u64::from(crc);
    // SAFETY: the caller promised SSE 4.2; `crc32` changes only `wide`.
    unsafe {
        core::arch::asm!(
            "crc32 {crc}, {word}",
            crc = inout(reg) wide,
            word = in(reg) word,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    wide as u32
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn add_byte(mut crc: u32, byte: u8) -> u32 {
    // SAFETY: as for a word.
    unsafe {
        core::arch::asm!(
            "crc32 {crc:e}, {byte}",
            crc = inout(reg) crc,
            byte = in(reg_byte) byte,
            options(pure, nomem, nostack, preserves_flags),
        );
    }
    crc
}

/// Continues `crc` over [`PART`] zero bytes. The CRC of a text is that of its
/// first part, continued so over the length of the rest, XORed with that of
/// the rest from zero on.
fn pass_part(crc: u32) -> u32 {
    pass(&PASSED, crc)
}

/// Continues `crc` over 4096 zero bytes, the size of a block. So the standard
/// CRC-32C of a text with a block after it is that of the text, continued so,
/// XORed with that of the block.
pub fn pass_block(crc: u32) -> u32 {
    pass(&PASSED_BLOCK, crc)
}

fn pass(tables: &[[u32; 256]; 4], crc: u32) -> u32 {
    let bytes = crc.to_le_bytes();
    tables[0][bytes[0] as usize]
        ^ tables[1][bytes[1] as usize]
        ^ tables[2][bytes[2] as usize]
        ^ tables[3][bytes[3] as usize]
}

/// What [`pass_part`] makes of each value of each byte of a CRC. As it is
/// linear, that of a whole one is their XOR.
static PASSED: [[u32; 256]; 4] = passed_tables(PART);
static PASSED_BLOCK: [[u32; 256]; 4] = passed_tables(4096);

const fn passed_tables(len: usize) -> [[u32; 256]; 4] {
    let step = crc32c_tables()[0];
    let mut tables = [[0u32; 256]; 4];
    let mut k = 0;
    while k < 4 {
        let mut bit = 0;
        while bit < 8 {
            let mut crc = 1u32 << (8 * k + bit);
            let mut passed = 0;
            while passed < len {
                crc = step[(crc & 0xff) as usize] ^ (crc >> 8);
                passed += 1;
            }
            // The values with this bit as their highest.
            let low = 1 << bit;
            let mut rest = 0;
            while rest < low {
                tables[k][low + rest] = tables[k][rest] ^ crc;
                rest += 1;
            }
            bit += 1;
        }
        k += 1;
    }
    tables
}

/// Slicing by eight: one look-up in each of eight tables for every eight
/// bytes.
fn by_tables(crc: u32, data: &[u8]) -> u32 {
    let mut crc = crc;
    let (words, rest) = data.as_chunks::<8>();
    for word in words {
        let low = crc ^ u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
        crc = CRC32C[7][(low & 0xff) as usize]
            ^ CRC32C[6][((low >> 8) & 0xff) as usize]
            ^ CRC32C[5][((low >> 16) & 0xff) as usize]
            ^ CRC32C[4][(low >> 24) as usize]
            ^ CRC32C[3][word[4] as usize]
            ^ CRC32C[2][word[5] as usize]
            ^ CRC32C[1][word[6] as usize]
            ^ CRC32C[0][word[7] as usize];
    }
    for &byte in rest {
        crc = CRC32C[0][((crc ^ byte as u32) & 0xff) as usize] ^ (crc >> 8);
    }
    crc
}

/// Slicing-by-8 tables: `CRC32C[k][b]` is the CRC of byte `b` followed by
/// `k` zero bytes.
static CRC32C: [[u32; 256]; 8] = crc32c_tables();

const fn crc32c_tables() -> [[u32; 256]; 8] {
    let mut tables = [[0u32; 256]; 8];
    let mut byte = 0;
    while byte < 256 {
        let mut crc = byte as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
            bit += 1;
        }
        tables[0][byte] = crc;
        byte += 1;
    }
    let mut byte = 0;
    while byte < 256 {
        let mut k = 1;
        while k < 8 {
            let previous = tables[k - 1][byte];
            tables[k][byte] = (previous >> 8) ^ tables[0][(previous & 0xff) as usize];
            k += 1;
        }
        byte += 1;
    }
    tables
}

#[cfg(test)]
mod tests {
    use super::*;

    fn standard_crc32c(data: &[u8]) -> u32 {
        !crc32c(!0, data)
    }

    /// RFC 3720, appendix B.4.
    #[test]
    fn crc32c_matches_rfc_3720() {
        assert_eq!(standard_crc32c(&[0; 32]), 0x8A91_36AA);
        assert_eq!(standard_crc32c(&[0xFF; 32]), 0x62A8_AB43);
        let ascending: [u8; 32] = core::array::from_fn(|i| i as u8);
        assert_eq!(standard_crc32c(&ascending), 0x46DD_794E);
        let descending: [u8; 32] = core::array::from_fn(|i| 31 - i as u8);
        assert_eq!(standard_crc32c(&descending), 0x113F_DB5C);
        let read_pdu = [
            0x01, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x14,
            0x00, 0x00, 0x00, 0x18, 0x28, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(standard_crc32c(&read_pdu), 0xD996_3A56);
        assert_eq!(standard_crc32c(b"123456789"), 0xE306_9283);
    }

    fn has_instructions() -> bool {
        #[cfg(target_arch = "aarch64")]
        return std::arch::is_aarch64_feature_detected!("crc");
        #[cfg(target_arch = "x86_64")]
        return std::arch::is_x86_feature_detected!("sse4.2");
        #[allow(unreachable_code)]
        false
    }

    /// One bit at a time, as the polynomial says.
    fn by_bits(mut crc: u32, data: &[u8]) -> u32 {
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0x82F6_3B78 * (crc & 1));
            }
        }
        crc
    }

    /// Every place of the first byte in two words, with every length up to
    /// a few words, around the size of three parts and of whole blocks.
    #[test]
    fn instructions_and_tables_match_the_polynomial() {
        #[repr(align(16))]
        struct Aligned([u8; 16_400]);
        let data = Aligned(core::array::from_fn(|i| {
            ((i as u32).wrapping_mul(2_654_435_761) >> 13) as u8
        }));
        let around = |len: usize| len - 17..len + 18;
        let lens = (0..80)
            .chain(around(3 * PART))
            .chain(around(6 * PART))
            .chain(around(4096))
            .chain([16 << 10]);
        for start in 0..16 {
            for len in lens.clone() {
                let part = &data.0[start..start + len];
                for seed in [0, !0, 0x1234_5678] {
                    let sum = by_bits(seed, part);
                    assert_eq!(by_tables(seed, part), sum, "start {start} len {len}");
                    if has_instructions() {
                        // SAFETY: the CPU has them.
                        let fast = unsafe { by_instructions(seed, part) };
                        assert_eq!(fast, sum, "start {start} len {len}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_block_comes_after_a_text() {
        let data: Vec<u8> = (0..5000u32).map(|i| ((i * i) >> 3) as u8).collect();
        for len in [0, 1, 500, 904] {
            let (text, block) = data[..len + 4096].split_at(len);
            let both = pass_block(standard_crc32c(text)) ^ standard_crc32c(block);
            assert_eq!(both, standard_crc32c(&data[..len + 4096]));
        }
    }

    #[test]
    fn crc32c_continues_across_splits() {
        let data: [u8; 61] = core::array::from_fn(|i| (i * 37 + 11) as u8);
        let whole = crc32c(!0, &data);
        for split in 0..data.len() {
            let (head, tail) = data.split_at(split);
            assert_eq!(crc32c(crc32c(!0, head), tail), whole);
        }
    }
}
