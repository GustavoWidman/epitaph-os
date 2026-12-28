//! Which of several queues a packet goes to.

use core::net::IpAddr;

use abi::Errno;
use spin::Once;

use crate::{
    context::Context,
    expr::{jenkins, scale, Build},
    wire::Result,
};

/// Queues with consecutive numbers, of which each packet goes to one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Balance {
    pub first: u16,
    pub count: u16,
}

/// What nobody can choose addresses by to have one queue get all packets. It is
/// one for all rules, so that they agree on where a connection goes.
static SEED: Once<u32> = Once::new();

impl Balance {
    pub fn new(first: u16, count: u16, build: &Build) -> Result<Balance> {
        if count == 0 {
            return Err(Errno::EINVAL.into());
        }
        if first.checked_add(count - 1).is_none() {
            return Err(Errno::ERANGE.into());
        }
        SEED.call_once(|| build.batch.random());
        Ok(Balance { first, count })
    }

    /// The queue for a packet: that of the CPU, or else the one that both
    /// directions of its connection have.
    pub fn choose(&self, context: &Context, by_cpu: bool) -> u16 {
        let count = u32::from(self.count);
        let at = match (self.count, by_cpu) {
            (..=1, _) => 0,
            (_, true) => context.host.cpu() % count,
            (_, false) if !context.is_ip() => 0,
            (_, false) => {
                let datagram = &context.datagram;
                let ends = (datagram.src, datagram.dst, datagram.protocol);
                let seed = SEED.get().copied().unwrap_or_default();
                scale(hash(ends, seed), count)
            }
        };
        self.first + at as u16
    }
}

/// The same for a packet and one that answers it.
fn hash((src, dst, protocol): (IpAddr, IpAddr, u8), seed: u32) -> u32 {
    let mut bytes = [0; 33];
    let number = |address| match address {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    };
    let (src, dst) = (number(src), number(dst));
    bytes[..16].copy_from_slice(&src.min(dst).to_le_bytes());
    bytes[16..32].copy_from_slice(&src.max(dst).to_le_bytes());
    bytes[32] = protocol;
    jenkins(&bytes, seed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_directions_have_one_hash_and_others_do_not() {
        let (a, b, c) = (
            IpAddr::from([10, 0, 0, 1]),
            IpAddr::from([10, 0, 0, 2]),
            IpAddr::from([10, 0, 0, 3]),
        );
        assert_eq!(hash((a, b, 6), 1), hash((b, a, 6), 1));
        assert_ne!(hash((a, b, 6), 1), hash((a, c, 6), 1));
        assert_ne!(hash((a, b, 6), 1), hash((a, b, 17), 1));
        assert_ne!(hash((a, b, 6), 1), hash((a, b, 6), 2));
    }

    #[test]
    fn connections_spread_over_the_queues() {
        let mut counts = [0; 4];
        for last in 0..=255 {
            let ends = ([10, 0, 0, last].into(), [10, 0, 1, 1].into(), 6);
            counts[scale(hash(ends, 7), 4) as usize] += 1;
        }
        assert!(
            counts.iter().all(|count| (32..=96).contains(count)),
            "{counts:?}"
        );
    }
}
