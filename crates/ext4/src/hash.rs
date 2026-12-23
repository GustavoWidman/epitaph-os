//! The directory name hashes an htree index is ordered by.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HashKind {
    Legacy,
    HalfMd4,
    Tea,
}

impl HashKind {
    /// The kind a `dx_root` or superblock stores as `hash_version`.
    pub(crate) fn from_version(version: u8) -> Option<Self> {
        match version {
            0 => Some(Self::Legacy),
            1 => Some(Self::HalfMd4),
            2 => Some(Self::Tea),
            _ => None,
        }
    }
}

const DEFAULT_SEED: [u32; 4] = [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476];

/// The major hash of `name`, see [`name_hashes`].
pub(crate) fn name_hash(kind: HashKind, unsigned: bool, seed: [u32; 4], name: &[u8]) -> u32 {
    name_hashes(kind, unsigned, seed, name).0
}

/// The major hash of `name`, which an index is ordered by, and the minor one,
/// which tells most names with the same major one apart. `unsigned` reads name
/// bytes as unsigned chars, as the superblock's unsigned-hash flag asks; an
/// all-zero `seed` means the default one.
pub(crate) fn name_hashes(
    kind: HashKind,
    unsigned: bool,
    seed: [u32; 4],
    name: &[u8],
) -> (u32, u32) {
    let mut state = if seed == [0; 4] { DEFAULT_SEED } else { seed };
    let (hash, minor) = match kind {
        HashKind::Legacy => (legacy(name, unsigned), 0),
        HashKind::HalfMd4 => {
            for start in (0..name.len()).step_by(32) {
                half_md4(&mut state, &words::<8>(&name[start..], unsigned));
            }
            (state[1], state[2])
        }
        HashKind::Tea => {
            for start in (0..name.len()).step_by(16) {
                tea(&mut state, &words::<4>(&name[start..], unsigned));
            }
            (state[0], state[1])
        }
    };
    // The lowest bit marks hash collisions in the index, and the largest
    // value is the end-of-directory position.
    let major = match hash & !1 {
        0xFFFF_FFFE => 0xFFFF_FFFC,
        hash => hash,
    };
    (major, minor)
}

fn char_value(byte: u8, unsigned: bool) -> u32 {
    if unsigned {
        byte as u32
    } else {
        byte as i8 as u32
    }
}

fn legacy(name: &[u8], unsigned: bool) -> u32 {
    let (mut hash0, mut hash1) = (0x12A3_FE2Du32, 0x37AB_E8F9u32);
    for &byte in name {
        let mut hash =
            hash1.wrapping_add(hash0 ^ char_value(byte, unsigned).wrapping_mul(7_152_373));
        if hash & 0x8000_0000 != 0 {
            hash = hash.wrapping_sub(0x7FFF_FFFF);
        }
        hash1 = hash0;
        hash0 = hash;
    }
    hash0 << 1
}

/// Packs up to `N * 4` bytes of `rest` into words, padded with a pattern of
/// the remaining length.
fn words<const N: usize>(rest: &[u8], unsigned: bool) -> [u32; N] {
    let len = rest.len() as u32;
    let pad = (len | (len << 8)) | ((len | (len << 8)) << 16);
    let mut out = [pad; N];
    let mut value = pad;
    let mut filled = 0;
    for (i, &byte) in rest.iter().take(N * 4).enumerate() {
        value = char_value(byte, unsigned).wrapping_add(value << 8);
        if i % 4 == 3 {
            out[filled] = value;
            filled += 1;
            value = pad;
        }
    }
    if filled < N {
        out[filled] = value;
    }
    out
}

fn tea(state: &mut [u32; 4], input: &[u32; 4]) {
    let (mut b0, mut b1) = (state[0], state[1]);
    let [a, b, c, d] = *input;
    let mut sum = 0u32;
    for _ in 0..16 {
        sum = sum.wrapping_add(0x9E37_79B9);
        b0 = b0.wrapping_add(
            (b1 << 4).wrapping_add(a) ^ b1.wrapping_add(sum) ^ (b1 >> 5).wrapping_add(b),
        );
        b1 = b1.wrapping_add(
            (b0 << 4).wrapping_add(c) ^ b0.wrapping_add(sum) ^ (b0 >> 5).wrapping_add(d),
        );
    }
    state[0] = state[0].wrapping_add(b0);
    state[1] = state[1].wrapping_add(b1);
}

fn half_md4(state: &mut [u32; 4], input: &[u32; 8]) {
    fn f(x: u32, y: u32, z: u32) -> u32 {
        z ^ (x & (y ^ z))
    }
    fn g(x: u32, y: u32, z: u32) -> u32 {
        (x & y).wrapping_add((x ^ y) & z)
    }
    fn h(x: u32, y: u32, z: u32) -> u32 {
        x ^ y ^ z
    }
    const K2: u32 = 0o13240474631;
    const K3: u32 = 0o15666365641;
    // Each round: (function, constant, [(word, shift); 8]); the registers
    // rotate a, d, c, b through the steps.
    type Round = (fn(u32, u32, u32) -> u32, u32, [(usize, u32); 8]);
    const ROUNDS: [Round; 3] = [
        (
            f,
            0,
            [
                (0, 3),
                (1, 7),
                (2, 11),
                (3, 19),
                (4, 3),
                (5, 7),
                (6, 11),
                (7, 19),
            ],
        ),
        (
            g,
            K2,
            [
                (1, 3),
                (3, 5),
                (5, 9),
                (7, 13),
                (0, 3),
                (2, 5),
                (4, 9),
                (6, 13),
            ],
        ),
        (
            h,
            K3,
            [
                (3, 3),
                (7, 9),
                (2, 11),
                (6, 15),
                (1, 3),
                (5, 9),
                (0, 11),
                (4, 15),
            ],
        ),
    ];
    let mut r = *state;
    for (function, constant, steps) in ROUNDS {
        for (step, (word, shift)) in steps.into_iter().enumerate() {
            // Step 0 updates a with (b, c, d), step 1 updates d with (a, b, c)...
            let target = (4 - step % 4) % 4;
            let (x, y, z) = (
                r[(target + 1) % 4],
                r[(target + 2) % 4],
                r[(target + 3) % 4],
            );
            r[target] = r[target]
                .wrapping_add(function(x, y, z))
                .wrapping_add(input[word].wrapping_add(constant))
                .rotate_left(shift);
        }
    }
    for (state, r) in state.iter_mut().zip(r) {
        *state = state.wrapping_add(r);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seed `debugfs -R "dx_hash -s 0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"`
    /// parses from its UUID.
    const SEED: [u32; 4] = [0x3C2D_1E0F, 0x7869_5A4B, 0xB4A5_9687, 0xF0E1_D2C3];

    const NAMES: [&[u8]; 6] = [
        b"",
        b"a",
        b"lost+found",
        b"hello-world.txt",
        b"caf\xC3\xA9-\xFF\x80",
        b"0123456789abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    ];

    /// Hashes of `NAMES` from e2fsprogs 1.47.4,
    /// `debugfs -R "dx_hash -h <version> [-s <seed>] <name>"`, for versions
    /// 0 to 5 (legacy, half_md4, tea, then their unsigned variants), without
    /// and with `SEED`.
    const EXPECTED: [[[u32; 6]; 2]; 6] = [
        [
            [
                0x2547FC5A, 0xE74B53E2, 0x5E2ABA24, 0x79413E1E, 0x29730C82, 0x2180AC72,
            ],
            [
                0x2547FC5A, 0xE74B53E2, 0x5E2ABA24, 0x79413E1E, 0x29730C82, 0x2180AC72,
            ],
        ],
        [
            [
                0xEFCDAB88, 0xD5FA7D7A, 0x591DE422, 0xCD643256, 0xF8949282, 0xF8773D34,
            ],
            [
                0x78695A4A, 0x3E64FDE2, 0x78845FC2, 0x5AE849F8, 0x5EE4A456, 0x5EAD7822,
            ],
        ],
        [
            [
                0x67452300, 0x6D0EA4C0, 0x2DBF9E80, 0xE05D56E6, 0x4004DA98, 0xB4647536,
            ],
            [
                0x3C2D1E0E, 0xA9217068, 0x02854A7E, 0x1B9C2D20, 0x36B6E922, 0xF2A881FA,
            ],
        ],
        [
            [
                0x2547FC5A, 0xE74B53E2, 0x5E2ABA24, 0x79413E1E, 0xA8875488, 0x2180AC72,
            ],
            [
                0x2547FC5A, 0xE74B53E2, 0x5E2ABA24, 0x79413E1E, 0xA8875488, 0x2180AC72,
            ],
        ],
        [
            [
                0xEFCDAB88, 0xD5FA7D7A, 0x591DE422, 0xCD643256, 0xE28FB8C8, 0xF8773D34,
            ],
            [
                0x78695A4A, 0x3E64FDE2, 0x78845FC2, 0x5AE849F8, 0xCB8E61D0, 0x5EAD7822,
            ],
        ],
        [
            [
                0x67452300, 0x6D0EA4C0, 0x2DBF9E80, 0xE05D56E6, 0x5197E732, 0xB4647536,
            ],
            [
                0x3C2D1E0E, 0xA9217068, 0x02854A7E, 0x1B9C2D20, 0x460F6654, 0xF2A881FA,
            ],
        ],
    ];

    #[test]
    fn hashes_match_e2fsprogs() {
        for (version, by_seed) in EXPECTED.iter().enumerate() {
            let kind = HashKind::from_version(version as u8 % 3).unwrap();
            let unsigned = version >= 3;
            for (seed, expected) in [[0; 4], SEED].into_iter().zip(by_seed) {
                for (name, &hash) in NAMES.iter().zip(expected) {
                    assert_eq!(
                        name_hash(kind, unsigned, seed, name),
                        hash,
                        "version {version}, seed {seed:x?}, name {name:?}"
                    );
                }
            }
        }
    }
}
