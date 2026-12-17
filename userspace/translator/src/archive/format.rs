//! Reject an incompatible image before decoding any native instructions.
extern crate alloc;
use alloc::vec::Vec;
use translate::{Arch, Features};

const FORMAT: u32 = 3;
pub const MAX_OBSERVATIONS: usize = 256;

const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_GID: u64 = 13;
const AT_EGID: u64 = 14;
const AT_SECURE: u64 = 23;

/// Pure trust decision over auxiliary vector entries. Cache access is enabled
/// only when `AT_SECURE` is never set and all four real/effective IDs are
/// present and match.
pub fn trusted_auxv(
    host: impl IntoIterator<Item = (u64, u64)>,
    program: impl IntoIterator<Item = (u64, u64)>,
) -> bool {
    let mut secure = false;
    let (mut uid, mut euid, mut gid, mut egid) = (None, None, None, None);
    for (kind, value) in host {
        match kind {
            AT_UID => uid = Some(value),
            AT_EUID => euid = Some(value),
            AT_GID => gid = Some(value),
            AT_EGID => egid = Some(value),
            AT_SECURE => secure |= value != 0,
            _ => {}
        }
    }
    for (kind, value) in program {
        if kind == AT_SECURE {
            secure |= value != 0;
        }
    }
    !secure
        && matches!(
            (uid, euid, gid, egid),
            (Some(u), Some(eu), Some(g), Some(eg)) if u == eu && g == eg
        )
}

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

    #[test]
    fn auxv_trust_checks_secure_and_ids() {
        let base = [
            (AT_UID, 1000),
            (AT_EUID, 1000),
            (AT_GID, 1000),
            (AT_EGID, 1000),
        ];
        assert!(trusted_auxv(base, []));
        assert!(trusted_auxv(base, [(AT_SECURE, 0)]));
        // AT_SECURE set with equal IDs must disable caching (on either stack).
        assert!(!trusted_auxv([(AT_SECURE, 1)].into_iter().chain(base), []));
        assert!(!trusted_auxv(base, [(AT_SECURE, 1)]));
        assert!(!trusted_auxv(
            base.into_iter().chain([(AT_SECURE, 1), (AT_SECURE, 0)]),
            [],
        ));
        // Mismatched real/effective UID or GID must disable caching.
        assert!(!trusted_auxv(
            [
                (AT_UID, 1000),
                (AT_EUID, 0),
                (AT_GID, 1000),
                (AT_EGID, 1000)
            ],
            [],
        ));
        assert!(!trusted_auxv(
            [
                (AT_UID, 1000),
                (AT_EUID, 1000),
                (AT_GID, 1000),
                (AT_EGID, 0)
            ],
            [],
        ));
        // Missing any of the four ID entries must fail closed.
        for drop_idx in 0..base.len() {
            let partial = base
                .into_iter()
                .enumerate()
                .filter_map(|(i, pair)| (i != drop_idx).then_some(pair));
            assert!(!trusted_auxv(partial, [(AT_SECURE, 0)]), "drop {drop_idx}");
        }
    }
}
