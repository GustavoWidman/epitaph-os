//! Byte-at-a-time AES reference. Generate both substitution tables
//! from the field definition and use explicit MixColumns matrices.

use super::{integer::sample, Arch, Random, SEED};

fn product(a: u8, b: u8) -> u8 {
    let mut p = 0;
    for i in (0..8).rev() {
        p = (p << 1) ^ if p & 128 != 0 { 0x1b } else { 0 };
        if (b >> i) & 1 != 0 {
            p ^= a;
        }
    }
    p
}

fn tables() -> [[u8; 256]; 2] {
    let mut result = [[0; 256]; 2];
    for i in 0..=255 {
        let x = (1..=255).find(|&j| product(i, j) == 1).unwrap_or(0);
        let y = (0..5).fold(0x63, |y, n| y ^ x.rotate_left(n));
        result[0][usize::from(i)] = y;
        result[1][usize::from(y)] = i;
    }
    result
}

fn reference(
    op: u8,
    rc: Option<u8>,
    mut x: [u8; 16],
    y: [u8; 16],
    tables: &[[u8; 256]; 2],
) -> [u8; 16] {
    if let Some(rc) = rc {
        let mut result = [0; 16];
        for i in [0, 8] {
            let word = std::array::from_fn::<_, 4, _>(|j| tables[0][usize::from(y[i + 4 + j])]);
            result[i..i + 4].copy_from_slice(&word);
            result[i + 4..i + 8].copy_from_slice(&[word[1] ^ rc, word[2], word[3], word[0]]);
        }
        return result;
    }
    let inverse = matches!(op, 0xdb | 0xde | 0xdf);
    if op == 0xdb {
        x = y;
    } else {
        let table = &tables[usize::from(inverse)];
        for row in 0..4 {
            let mut bytes = std::array::from_fn::<_, 4, _>(|i| table[usize::from(x[4 * i + row])]);
            if inverse {
                bytes.rotate_right(row);
            } else {
                bytes.rotate_left(row);
            }
            for (column, byte) in bytes.into_iter().enumerate() {
                x[4 * column + row] = byte;
            }
        }
    }
    if matches!(op, 0xdb | 0xdc | 0xde) {
        let matrix = if inverse {
            [14, 11, 13, 9]
        } else {
            [2, 3, 1, 1]
        };
        for column in x.as_chunks_mut::<4>().0 {
            let input = *column;
            for (i, byte) in column.iter_mut().enumerate() {
                *byte = (0..4).fold(0, |sum, k| sum ^ product(matrix[k], input[(i + k) % 4]));
            }
        }
    }
    if op != 0xdb {
        for (byte, key) in x.iter_mut().zip(y) {
            *byte ^= key;
        }
    }
    x
}

pub(super) fn check() {
    let mut rng = Random(SEED ^ 0xa35);
    let tables = tables();
    for (map, op) in (0xdb..=0xdf).map(|op| (0x38, op)).chain([(0x3a, 0xdf)]) {
        for source in [0xc0, 0xc1, 0x06] {
            for iteration in 0..2 {
                let mut c = sample(Arch::X86, &mut rng);
                c.bytes = vec![0x66, 0x0f, map, op, source];
                let rc = if map == 0x3a {
                    let byte = if iteration == 0 { 0 } else { rng.next() as u8 };
                    c.bytes.push(byte);
                    Some(byte)
                } else {
                    None
                };
                let bytes = |pair: [u64; 2]| {
                    pair.map(u64::to_le_bytes)
                        .as_flattened()
                        .try_into()
                        .unwrap()
                };
                let y = match source {
                    0x06 => [c.memory[0], c.memory[1]],
                    _ => c.before.v[usize::from(source & 1)],
                };
                let mut expected = c.before.clone();
                let result = reference(op, rc, bytes(c.before.v[0]), bytes(y), &tables);
                expected.v[0] =
                    [0, 8].map(|i| u64::from_le_bytes(result[i..i + 8].try_into().unwrap()));
                expected.pc = c.bytes.len() as u64;
                let actual = c.execute(false);
                assert_eq!(actual, (expected, c.memory), "{:02x?}", c.bytes);
                let mut features = super::host::features();
                if features.aes {
                    features.aes = false;
                    assert_eq!(actual, c.linked_with(features));
                    #[cfg(target_arch = "x86_64")]
                    assert_eq!(actual, c.execute(true));
                }
            }
        }
    }
}
