//! Reject an incompatible image before decoding any native instructions.
extern crate alloc;
use alloc::vec::Vec;
use translate::{Arch, Features, Unit};

const FORMAT: u32 = 5;
pub const MAX_OBSERVATIONS: usize = 256;

pub const AT_UID: u64 = 11;
pub const AT_EUID: u64 = 12;
pub const AT_GID: u64 = 13;
pub const AT_EGID: u64 = 14;
pub const AT_SECURE: u64 = 23;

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
    const P1: u64 = 0x9e37_79b1_85eb_ca87;
    const P2: u64 = 0xc2b2_ae3d_27d4_eb4f;
    const P3: u64 = 0x1656_67b1_9e37_79f9;
    const P4: u64 = 0x85eb_ca77_c2b2_ae63;
    const P5: u64 = 0x27d4_eb2f_1656_67c5;
    #[inline(always)]
    fn round(acc: u64, input: u64) -> u64 {
        acc.wrapping_add(input.wrapping_mul(P2))
            .rotate_left(31)
            .wrapping_mul(P1)
    }
    #[inline(always)]
    fn merge(acc: u64, lane: u64) -> u64 {
        (acc ^ round(0, lane)).wrapping_mul(P1).wrapping_add(P4)
    }
    let (blocks, tail) = bytes.as_chunks::<32>();
    let mut h = if !blocks.is_empty() {
        let mut v1 = P1.wrapping_add(P2);
        let mut v2 = P2;
        let mut v3 = 0u64;
        let mut v4 = 0u64.wrapping_sub(P1);
        for block in blocks {
            v1 = round(v1, u64::from_le_bytes(block[0..8].try_into().unwrap()));
            v2 = round(v2, u64::from_le_bytes(block[8..16].try_into().unwrap()));
            v3 = round(v3, u64::from_le_bytes(block[16..24].try_into().unwrap()));
            v4 = round(v4, u64::from_le_bytes(block[24..32].try_into().unwrap()));
        }
        let mut acc = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        acc = merge(acc, v1);
        acc = merge(acc, v2);
        acc = merge(acc, v3);
        merge(acc, v4)
    } else {
        P5
    };
    h = h.wrapping_add(bytes.len() as u64);
    let (words, rest) = tail.as_chunks::<8>();
    for &word in words {
        h ^= round(0, u64::from_le_bytes(word));
        h = h.rotate_left(27).wrapping_mul(P1).wrapping_add(P4);
    }
    for &byte in rest {
        h ^= u64::from(byte).wrapping_mul(P5);
        h = h.rotate_left(11).wrapping_mul(P1);
    }
    h ^= h >> 33;
    h = h.wrapping_mul(P2);
    h ^= h >> 29;
    h = h.wrapping_mul(P3);
    h ^ (h >> 32)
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

fn word(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

/// Walk a bucket chain starting at `head`, skipping any corrupt record so a
/// valid entry later in the chain can still be returned by `accept`.
#[allow(clippy::too_many_arguments)]
pub fn lookup_bucket<T>(
    bytes: &[u8],
    chain: &[(u32, u32)],
    head: u32,
    tag: u32,
    shared_prefix: &[u8],
    hot: bool,
    limit: usize,
    mut accept: impl FnMut(Unit, Vec<(u64, u64)>) -> Option<T>,
) -> Option<T> {
    let mut index = head;
    while index != 0 {
        let Some(&(at, next)) = chain.get(index as usize - 1) else {
            break;
        };
        index = next;
        let at = at as usize;
        let Some(record_tag) = word(bytes, at + 4) else {
            continue;
        };
        if record_tag != tag {
            continue;
        }
        let Some(len) = word(bytes, at) else {
            continue;
        };
        let Some(end) = at.checked_add(len as usize) else {
            continue;
        };
        let Some(kind) = bytes.get(at + 8).copied() else {
            continue;
        };
        let prefix = match kind {
            0 => &[][..],
            1 => shared_prefix,
            _ => continue,
        };
        let Some(mut payload) = bytes.get(at + 9..end) else {
            continue;
        };
        let mut observed = Vec::new();
        if hot {
            let Some((counts, size)) = decode_observations(payload) else {
                continue;
            };
            observed = counts;
            payload = &payload[size..];
        }
        let Some((mut unit, n)) = Unit::decode(payload, limit) else {
            continue;
        };
        if !unit.text.code.is_empty() || n == payload.len() {
            continue;
        }
        let Some(total) = prefix.len().checked_add(payload.len() - n) else {
            continue;
        };
        if total > limit {
            continue;
        }
        unit.text.code.reserve_exact(total);
        unit.text.code.extend_from_slice(prefix);
        unit.text.code.extend_from_slice(&payload[n..]);
        if let Some(found) = accept(unit, observed) {
            return Some(found);
        }
    }
    None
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
    fn checksum_covers_short_and_boundary_lengths() {
        let mut data = alloc::vec![0u8; 96];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(37).wrapping_add(11);
        }
        for len in [0, 1, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 65, 96] {
            let base = checksum(&data[..len]);
            for i in 0..len {
                data[i] ^= 1;
                assert_ne!(checksum(&data[..len]), base, "len={len} i={i}");
                data[i] ^= 1;
            }
        }
    }

    #[test]
    #[ignore]
    fn checksum_speed() {
        let buf = alloc::vec![0x5au8; 8 << 20];
        let mut sink = 0u64;
        for _ in 0..4 {
            sink ^= checksum(core::hint::black_box(&buf));
        }
        let iters = 32usize;
        let start = std::time::Instant::now();
        for _ in 0..iters {
            sink ^= checksum(core::hint::black_box(&buf));
        }
        let elapsed = start.elapsed();
        let mib = (iters * 8) as f64;
        let ms_per_mib = (elapsed.as_secs_f64() * 1000.0) / mib;
        let gib_per_s = mib / (elapsed.as_secs_f64() * 1024.0);
        std::eprintln!("checksum: {ms_per_mib:.4} ms/MiB ({gib_per_s:.2} GiB/s) sink={sink:#x}");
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

    #[test]
    fn lookup_skips_corrupt_records_in_bucket() {
        let code_in = [0xc3u8];
        let mut unit = translate::tiered_unit(
            X86,
            Arm,
            Features {
                relocatable: true,
                ..Default::default()
            },
            0x4000,
            0x10000,
            translate::Tier::Cold,
            |a| code_in.get(a.wrapping_sub(0x4000) as usize..),
        )
        .unwrap();
        let raw_code = core::mem::take(&mut unit.text.code);
        let tag = 0x1234_5678u32;

        let push = |buf: &mut Vec<u8>, chain: &mut Vec<(u32, u32)>, kind: u8, payload: &[u8]| {
            let at = buf.len();
            let len = (9 + payload.len()) as u32;
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(&tag.to_le_bytes());
            buf.push(kind);
            buf.extend_from_slice(payload);
            let prev = chain.len() as u32;
            chain.push((at as u32, prev));
        };

        for hot in [false, true] {
            let mut buf = Vec::new();
            let mut chain = Vec::new();
            let mut valid = Vec::new();
            if hot {
                encode_observations(&[(0, 5)], &mut valid);
            }
            unit.encode(&mut valid);
            valid.extend_from_slice(&raw_code);
            // Valid record goes first, so corrupt records pushed after it are visited first.
            push(&mut buf, &mut chain, 0, &valid);
            // Bad prefix kind.
            push(&mut buf, &mut chain, 99, &valid);
            // Corrupt unit (or observations) bytes.
            push(&mut buf, &mut chain, 0, &[0xff, 0xff, 0xff]);
            // Oversized observations count when hot.
            if hot {
                push(
                    &mut buf,
                    &mut chain,
                    0,
                    &(MAX_OBSERVATIONS as u32 + 1).to_le_bytes(),
                );
            }
            let head = chain.len() as u32;
            let found = lookup_bucket(&buf, &chain, head, tag, &[], hot, 1 << 20, |u, obs| {
                Some((u, obs))
            });
            let (got, obs) = found.expect("valid record after corrupt entries must be found");
            assert_eq!(got.text.code, raw_code);
            assert_eq!(obs, if hot { alloc::vec![(0, 5)] } else { Vec::new() });
        }
    }
}
