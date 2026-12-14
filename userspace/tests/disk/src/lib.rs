//! What the disk tests share: the content of `/fixtures/random`, which
//! xtask writes from the same words.

/// The length of `/fixtures/random`.
pub const RANDOM_BYTES: u64 = 100 * 1024 * 1024;
pub const RANDOM_PATH: &str = "/fixtures/random";

const RANDOM_SEED: u64 = 0x6570_6974_6170_6800;

/// The byte of `/fixtures/random` at `offset`: the file is the little-endian
/// words `splitmix64(seed + index)`.
pub fn random_byte(offset: u64) -> u8 {
    splitmix64(RANDOM_SEED.wrapping_add(offset / 8)).to_le_bytes()[(offset % 8) as usize]
}

fn splitmix64(seed: u64) -> u64 {
    let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}
