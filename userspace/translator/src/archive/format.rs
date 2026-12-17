//! Reject an incompatible image before decoding any native instructions.
extern crate alloc;
use alloc::vec::Vec;
use translate::{Arch, Features};

const FORMAT: u32 = 3;
pub const MAX_OBSERVATIONS: usize = 256;

pub fn header(build: [u8; 20], guest: Arch, host: Arch, abi: u8, features: Features) -> Vec<u8> {
    let mut out = Vec::with_capacity(48);
    out.extend_from_slice(&FORMAT.to_le_bytes());
    out.extend_from_slice(&build);
    guest.encode(&mut out);
    host.encode(&mut out);
    out.push(abi);
    features.encode(&mut out);
    out
}

pub fn encode_observations(counts: &[(u64, u64)], out: &mut Vec<u8>) {
    let len = counts.len().min(MAX_OBSERVATIONS);
    out.extend_from_slice(&(len as u32).to_le_bytes());
    for &(offset, visits) in &counts[..len] {
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&visits.to_le_bytes());
    }
}

pub fn decode_observations(bytes: &[u8]) -> Option<(Vec<(u64, u64)>, usize)> {
    let count = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?) as usize;
    if count > MAX_OBSERVATIONS {
        return None;
    }
    let total = 4usize.checked_add(count.checked_mul(16)?)?;
    let body = bytes.get(4..total)?;
    let mut out = Vec::with_capacity(count);
    for chunk in body.as_chunks::<16>().0 {
        let offset = u64::from_le_bytes(chunk[..8].try_into().ok()?);
        let visits = u64::from_le_bytes(chunk[8..16].try_into().ok()?);
        out.push((offset, visits));
    }
    Some((out, total))
}

fn checksum(bytes: &[u8]) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    for &byte in bytes {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(PRIME);
    }
    hash
}

pub fn seal(bytes: &mut Vec<u8>) {
    bytes.extend_from_slice(&checksum(bytes).to_le_bytes());
}

pub fn verify(mut bytes: Vec<u8>, expected: &[u8]) -> Option<Vec<u8>> {
    let end = bytes.len().checked_sub(8)?;
    if !bytes[..end].starts_with(expected) || checksum(&bytes[..end]).to_le_bytes() != bytes[end..]
    {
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

    #[test]
    fn observations_round_trip_and_reject_oversized() {
        let sample = alloc::vec![(0, 1), (u64::MAX, 32), (4096, 17)];
        let mut encoded = Vec::new();
        encode_observations(&sample, &mut encoded);
        let (decoded, consumed) = decode_observations(&encoded).unwrap();
        assert_eq!(decoded, sample);
        assert_eq!(consumed, encoded.len());
        assert!(decode_observations(&encoded[..encoded.len() - 1]).is_none());
        assert!(decode_observations(&(MAX_OBSERVATIONS as u32 + 1).to_le_bytes()).is_none());
    }
}
