//! Where clients are, and which place has the most of something.

use core::{
    cmp::Reverse,
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
};

/// The address of a machine. Those of IPv4 are written as IPv6 has them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Address(pub [u8; 16]);

const IPV4: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

impl Address {
    pub fn v4(address: [u8; 4]) -> Address {
        let mut bytes = [0; 16];
        let (front, back) = bytes.split_at_mut(IPV4.len());
        front.copy_from_slice(&IPV4);
        back.copy_from_slice(&address);
        Address(bytes)
    }

    /// The four bytes of an address of IPv4.
    pub fn as_v4(&self) -> Option<[u8; 4]> {
        self.0.strip_prefix(&IPV4)?.try_into().ok()
    }

    /// What one party has all addresses of: with IPv6 a network of 64 bits,
    /// from which a machine takes as many addresses as it likes.
    pub fn place(&self) -> Place {
        let mut bytes = self.0;
        if self.as_v4().is_none() {
            bytes.iter_mut().skip(8).for_each(|byte| *byte = 0);
        }
        Place(bytes)
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.as_v4() {
            Some(bytes) => Ipv4Addr::from(bytes).fmt(f),
            None => Ipv6Addr::from(self.0).fmt(f),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place([u8; 16]);

/// One of several things that one has to go of.
#[derive(Clone, Copy, Debug)]
pub struct Candidate {
    pub place: Place,
    /// The least goes first.
    pub since: u64,
    /// What the caller knows it by.
    pub id: u32,
}

/// Which one goes: the oldest from the place that has the most of them. So one
/// place that has many cannot push out what others have. Sorts them.
pub fn pick(candidates: &mut [Candidate]) -> Option<u32> {
    candidates.sort_unstable_by_key(|one| (one.place, one.since, one.id));
    let groups = candidates.chunk_by(|a, b| a.place == b.place);
    // The oldest is the first of its group.
    let first = |group: &[Candidate]| group.first().copied();
    let most = groups.filter_map(|group| Some((group.len(), first(group)?)));
    most.max_by_key(|(count, first)| (*count, Reverse(first.since)))
        .map(|(_, first)| first.id)
}
