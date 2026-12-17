//! Reject an incompatible image before decoding any native instructions.
extern crate alloc;
use alloc::vec::Vec;
use translate::{Arch, Features};
use xxhash_rust::xxh3::xxh3_64;

const FORMAT: u32 = 2;

pub fn header(build: [u8; 20], guest: Arch, host: Arch, abi: u8, features: Features) -> Vec<u8> {
    bincode::encode_to_vec(
        (FORMAT, build, guest, host, abi, features),
        bincode::config::standard(),
    )
    .unwrap()
}

pub fn seal(bytes: &mut Vec<u8>) {
    bytes.extend_from_slice(&xxh3_64(bytes).to_le_bytes());
}

pub fn verify(mut bytes: Vec<u8>, expected: &[u8]) -> Option<Vec<u8>> {
    let end = bytes.len().checked_sub(8)?;
    if !bytes[..end].starts_with(expected) || xxh3_64(&bytes[..end]).to_le_bytes() != bytes[end..] {
        return None;
    }
    bytes.truncate(end);
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Arch::*;

    #[test]
    fn foreign_or_damaged_snapshot() {
        let features = Features {
            private_memory: true,
            ..Default::default()
        };
        let expected = header([1; 20], X86, Arm, 0, features);
        let mut bytes = expected.clone();
        bytes.extend(0..=255);
        seal(&mut bytes);
        assert!(verify(bytes.clone(), &expected).is_some());
        for i in 0..bytes.len() {
            assert!(verify(bytes[..i].to_vec(), &expected).is_none());
            for bit in 0..8 {
                bytes[i] ^= 1 << bit;
                assert!(verify(bytes.clone(), &expected).is_none());
                bytes[i] ^= 1 << bit;
            }
        }
        // Valid checksums with each compatibility field changed independently.
        for foreign in [
            header([2; 20], X86, Arm, 0, features),
            header([1; 20], Arm, X86, 0, features),
            header([1; 20], X86, Arm, 1, features),
            header(
                [1; 20],
                X86,
                Arm,
                0,
                Features {
                    rcpc: true,
                    ..features
                },
            ),
            header(
                [1; 20],
                X86,
                Arm,
                0,
                Features {
                    private_memory: false,
                    ..features
                },
            ),
        ] {
            assert!(verify(bytes.clone(), &foreign).is_none());
        }
    }
}
