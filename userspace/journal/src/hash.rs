//! The keyed table hash is local to one file. A cursor uses the same
//! lookup3 hash in every file, even when the table keys are different.

use siphasher::sip::SipHasher24;
use unit::journal::Id;

pub fn keyed(file: Id, bytes: &[u8]) -> u64 {
    SipHasher24::new_with_key(&file.bytes()).hash(bytes)
}

/// Bob Jenkins' hashlittle2 with both seeds zero. The journal puts the
/// primary result in the high half and the secondary in the low half.
pub fn jenkins(bytes: &[u8]) -> u64 {
    let [mut a, mut b, mut c] = [0xdead_beef_u32.wrapping_add(bytes.len() as u32); 3];
    let mut rest = bytes;
    while !rest.is_empty() {
        let mut tail = [0; 12];
        let block = if let Some((block, more)) = rest.split_first_chunk::<12>() {
            rest = more;
            block
        } else {
            tail[..rest.len()].copy_from_slice(rest);
            rest = &[];
            &tail
        };
        let word = |i| u32::from_le_bytes([block[i], block[i + 1], block[i + 2], block[i + 3]]);
        a = a.wrapping_add(word(0));
        b = b.wrapping_add(word(4));
        c = c.wrapping_add(word(8));
        if rest.is_empty() {
            c = (c ^ b).wrapping_sub(b.rotate_left(14));
            a = (a ^ c).wrapping_sub(c.rotate_left(11));
            b = (b ^ a).wrapping_sub(a.rotate_left(25));
            c = (c ^ b).wrapping_sub(b.rotate_left(16));
            a = (a ^ c).wrapping_sub(c.rotate_left(4));
            b = (b ^ a).wrapping_sub(a.rotate_left(14));
            c = (c ^ b).wrapping_sub(b.rotate_left(24));
            break;
        }
        for (x, y, z) in [(4, 6, 8), (16, 19, 4)] {
            a = a.wrapping_sub(c) ^ c.rotate_left(x);
            c = c.wrapping_add(b);
            b = b.wrapping_sub(a) ^ a.rotate_left(y);
            a = a.wrapping_add(c);
            c = c.wrapping_sub(b) ^ b.rotate_left(z);
            b = b.wrapping_add(a);
        }
    }
    u64::from(c) << 32 | u64::from(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reference_vectors() {
        let key = Id::from_bytes(std::array::from_fn(|i| i as u8)).unwrap();
        assert_eq!(keyed(key, b""), 0x726f_db47_dd0e_0e31);
        assert_eq!(keyed(key, &[0, 1, 2]), 0x8567_6696_d7fb_7e2d);
        assert_eq!(jenkins(b""), 0xdead_beef_dead_beef);
        let bytes: Vec<_> = (0..4096).map(|n| n as u8).collect();
        assert_eq!(jenkins(&bytes[..11]), 0x2ca6_817a_032e_5ed4);
        assert_eq!(jenkins(&bytes[..12]), 0x5e4a_a593_0cb6_e7e9);
        assert_eq!(jenkins(&bytes[..13]), 0xbc9d_6816_6bff_0f35);
        assert_eq!(jenkins(&bytes), 0xf237_ec2a_3d17_1d9d);
        assert_eq!(
            jenkins(b"Four score and seven years ago"),
            0x1777_0551_ce72_26e6
        );
    }
}
