//! AES against FIPS 197 and AES-XTS against IEEE 1619 and against an
//! implementation written from the text of both.

use aes::{
    soft::{Keys, WIDTH},
    Engine, Run, Xts,
};

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
    let pair = |pair: &[u8]| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16);
    digits.chunks(2).map(|p| pair(p).unwrap()).collect()
}

/// Multiplies in GF(2^8).
fn times(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = a << 1 ^ if a & 0x80 != 0 { 0x1b } else { 0 };
        b >>= 1;
    }
    product
}

/// The cipher as sections 4 and 5 of FIPS 197 describe it.
struct Plain {
    sbox: [u8; 256],
    keys: Vec<[u8; 16]>,
}

impl Plain {
    fn new(key: &[u8]) -> Plain {
        let sbox = std::array::from_fn(|x| {
            let inverse = (0..=255).find(|&y| times(x as u8, y) == 1).unwrap_or(0);
            let turned = (1..5).map(|n| inverse.rotate_left(n));
            turned.fold(inverse ^ 0x63, |a, b| a ^ b)
        });
        let words = key.len() / 4;
        let mut w: Vec<[u8; 4]> = key.as_chunks().0.to_vec();
        let mut constant = 1;
        for i in words..4 * (words + 7) {
            let mut word = w[i - 1];
            if i % words == 0 {
                word.rotate_left(1);
                word = word.map(|byte| sbox[byte as usize]);
                word[0] ^= constant;
                constant = times(constant, 2);
            } else if words > 6 && i % words == 4 {
                word = word.map(|byte| sbox[byte as usize]);
            }
            w.push(std::array::from_fn(|n| word[n] ^ w[i - words][n]));
        }
        let keys = w.chunks(4).map(|k| k.concat().try_into().unwrap());
        Plain {
            sbox,
            keys: keys.collect(),
        }
    }

    fn encrypt(&self, block: [u8; 16]) -> [u8; 16] {
        let add = |block: [u8; 16], key: &[u8; 16]| std::array::from_fn(|i| block[i] ^ key[i]);
        let mut state: [u8; 16] = add(block, &self.keys[0]);
        for (round, key) in self.keys.iter().enumerate().skip(1) {
            state = state.map(|byte| self.sbox[byte as usize]);
            state = std::array::from_fn(|i| state[(i + 4 * (i % 4)) % 16]);
            if round + 1 != self.keys.len() {
                state = std::array::from_fn(|i| {
                    let at = |row: usize| state[i / 4 * 4 + (i + row) % 4];
                    times(at(0), 2) ^ times(at(1), 3) ^ at(2) ^ at(3)
                });
            }
            state = add(state, key);
        }
        state
    }
}

/// XTS on one unit as section 5.3 of IEEE 1619 describes it.
fn plain_unit(key: &[u8], number: u64, data: &[u8]) -> Vec<u8> {
    let (first, second) = key.split_at(key.len() / 2);
    let (cipher, tweaker) = (Plain::new(first), Plain::new(second));
    let mut tweak = u128::from_le_bytes(tweaker.encrypt(u128::from(number).to_le_bytes()));
    let mut out = Vec::new();
    for block in data.as_chunks::<16>().0 {
        let block = (u128::from_le_bytes(*block) ^ tweak).to_le_bytes();
        let block = u128::from_le_bytes(cipher.encrypt(block)) ^ tweak;
        out.extend(block.to_le_bytes());
        tweak = tweak << 1 ^ if tweak >> 127 != 0 { 0x87 } else { 0 };
    }
    out
}

fn has_instructions() -> bool {
    #[cfg(target_arch = "aarch64")]
    return std::arch::is_aarch64_feature_detected!("aes");
    #[cfg(target_arch = "x86_64")]
    return std::arch::is_x86_feature_detected!("aes")
        && std::arch::is_x86_feature_detected!("sse4.1");
}

fn engines() -> Vec<Engine> {
    let mut engines = vec![Engine::Software];
    if has_instructions() {
        engines.push(Engine::Hardware);
    }
    engines
}

fn encrypt(xts: &Xts, run: Run, data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len(), run.unit * run.units);
    let mut out = vec![0; data.len()];
    // SAFETY: both have as many bytes as the run.
    unsafe { xts.encrypt(run, data.as_ptr(), out.as_mut_ptr()) };
    out
}

/// In place.
fn decrypt(xts: &Xts, run: Run, data: &[u8]) -> Vec<u8> {
    assert_eq!(data.len(), run.unit * run.units);
    let mut out = data.to_vec();
    // SAFETY: it has as many bytes as the run.
    unsafe { xts.decrypt(run, out.as_ptr(), out.as_mut_ptr()) };
    out
}

/// Bytes that look random.
fn bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        (x >> 32) as u8
    };
    (0..len).map(|_| next()).collect()
}

/// Appendix C of FIPS 197.
#[test]
fn single_blocks_are_those_of_fips_197() {
    let clear = hex("00112233445566778899aabbccddeeff");
    let key: Vec<u8> = (0..32).collect();
    for (key, expected) in [
        (&key[..16], "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (&key[..], "8ea2b7ca516745bfeafc49904b496089"),
    ] {
        let expected = hex(expected);
        assert_eq!(
            Plain::new(key).encrypt(clear[..].try_into().unwrap())[..],
            expected[..]
        );
        let keys = Keys::new(key).unwrap();
        let mut blocks: [u8; WIDTH] = clear.repeat(4).try_into().unwrap();
        keys.encrypt(&mut blocks);
        assert_eq!(blocks[..], expected.repeat(4)[..]);
        keys.decrypt(&mut blocks);
        assert_eq!(blocks[..], clear.repeat(4)[..]);
    }
}

/// Vectors 4 and 10 of IEEE 1619, appendix B: a unit of 512 bytes, with
/// AES-128 and AES-256. Only the first and last blocks are written out here;
/// the rest must agree with the plain implementation.
#[test]
fn units_are_those_of_ieee_1619() {
    let clear: Vec<u8> = (0..512).map(|i| i as u8).collect();
    let e = "2718281828459045235360287471352662497757247093699959574966967627";
    let pi = "3141592653589793238462643383279502884197169399375105820974944592";
    let short = hex(&(e[..32].to_string() + &pi[..32]));
    let long = hex(&(e.to_string() + pi));
    for (key, number, first) in [
        (&short, 0, "27a7479befa1d476489f308cd4cfa6e2"),
        (&long, 0xff, "1c3b3a102f770386e4836c99e370cf9b"),
    ] {
        let run = Run {
            number,
            step: 1,
            unit: 512,
            units: 1,
        };
        let expected = plain_unit(key, number, &clear);
        assert_eq!(expected[..16], hex(first)[..]);
        for engine in engines() {
            let xts = Xts::new(key, engine).unwrap();
            assert_eq!(encrypt(&xts, run, &clear), expected, "{engine:?}");
            assert_eq!(decrypt(&xts, run, &expected), clear, "{engine:?}");
        }
    }
}

/// Runs of both unit sizes, with either way to count them, from numbers that
/// fill 64 bits.
#[test]
fn runs_are_their_units_one_by_one() {
    let mut seed = 1;
    for len in [32, 64] {
        for (unit, step) in [(512, 1), (4096, 8), (4096, 1), (1024, 2)] {
            for (units, number) in [(1, 0), (3, 7), (9, u64::MAX - 20), (8, 1 << 40)] {
                seed += 1;
                let key = bytes(seed, len);
                let clear = bytes(seed + 1000, unit * units);
                let run = Run {
                    number,
                    step,
                    unit,
                    units,
                };
                let expected: Vec<u8> = clear
                    .chunks(unit)
                    .enumerate()
                    .flat_map(|(at, clear)| {
                        plain_unit(&key, number.wrapping_add(at as u64 * step), clear)
                    })
                    .collect();
                for engine in engines() {
                    let xts = Xts::new(&key, engine).unwrap();
                    assert_eq!(xts.engine(), engine);
                    assert!(encrypt(&xts, run, &clear) == expected, "{engine:?} {run:?}");
                    assert!(decrypt(&xts, run, &expected) == clear, "{engine:?} {run:?}");
                }
            }
        }
    }
}

#[test]
fn an_empty_run_touches_nothing() {
    for engine in engines() {
        let xts = Xts::new(&[1; 64], engine).unwrap();
        let run = Run {
            number: 0,
            step: 1,
            unit: 512,
            units: 0,
        };
        // SAFETY: nothing is read or written.
        unsafe { xts.encrypt(run, std::ptr::null(), std::ptr::null_mut()) };
    }
}

#[test]
fn keys_of_other_lengths_are_refused() {
    for len in [0, 16, 31, 33, 48, 63, 65, 128] {
        assert!(Xts::new(&vec![0; len], Engine::Software).is_none(), "{len}");
    }
}

/// The key comes back out of what each engine keeps of it, with both halves in
/// their places.
#[test]
fn the_key_can_be_read_back() {
    for len in [32, 64] {
        for engine in engines() {
            for seed in 0..64 {
                let key = bytes(seed, len);
                let xts = Xts::new(&key, engine).unwrap();
                assert_eq!(xts.key_len(), len, "{engine:?}");
                let mut read = vec![0; len];
                xts.write_key(&mut read);
                assert_eq!(read, key, "{engine:?}");
            }
        }
    }
}
