//! Which addresses are a peer's: where a packet to an address goes, and
//! which peer may send one from it. An address is one peer's at a time.

use alloc::collections::BTreeMap;
use core::net::IpAddr;

use net::route::trie::{Key, Trie};

/// The addresses that share their first `len` bits with `address`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Prefix {
    address: IpAddr,
    len: u8,
}

/// The bits of `address` from the top.
fn bits(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u128::from(address.to_bits()) << 96,
        IpAddr::V6(address) => address.to_bits(),
    }
}

impl Prefix {
    /// `None` if `len` is more than an address has.
    pub fn new(address: IpAddr, len: u8) -> Option<Prefix> {
        let address = match address {
            IpAddr::V4(v4) if len <= 32 => {
                let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
                IpAddr::V4((v4.to_bits() & mask).into())
            }
            IpAddr::V6(v6) if len <= 128 => {
                let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
                IpAddr::V6((v6.to_bits() & mask).into())
            }
            _ => return None,
        };
        Some(Prefix { address, len })
    }

    pub fn address(&self) -> IpAddr {
        self.address
    }

    /// How many bits the addresses share.
    pub fn bits(&self) -> u8 {
        self.len
    }

    fn key(&self) -> Key {
        Key {
            bits: bits(self.address),
            len: self.len,
        }
    }
}

#[derive(Clone)]
struct Owner<T> {
    peer: T,
    id: u64,
    /// Where the prefix is among its owner's.
    place: u64,
}

/// Finds the peer of an address. A copy is two references, and sees no
/// later change.
#[derive(Clone)]
pub struct Table<T> {
    v4: Trie<Owner<T>>,
    v6: Trie<Owner<T>>,
}

impl<T> Default for Table<T> {
    fn default() -> Table<T> {
        Table {
            v4: Trie::default(),
            v6: Trie::default(),
        }
    }
}

impl<T> Table<T> {
    fn family(&self, address: IpAddr) -> &Trie<Owner<T>> {
        match address {
            IpAddr::V4(_) => &self.v4,
            IpAddr::V6(_) => &self.v6,
        }
    }

    fn family_mut(&mut self, address: IpAddr) -> &mut Trie<Owner<T>> {
        match address {
            IpAddr::V4(_) => &mut self.v4,
            IpAddr::V6(_) => &mut self.v6,
        }
    }

    /// The peer with the longest prefix that `address` is in.
    pub fn peer(&self, address: IpAddr) -> Option<&T> {
        let family = self.family(address);
        family.find(bits(address), |owner| Some(&owner.peer))
    }
}

/// The prefixes of all peers.
pub struct Allowed<T> {
    table: Table<T>,
    /// The prefixes of each peer by its id, in the order they came.
    peers: BTreeMap<u64, BTreeMap<u64, Prefix>>,
    places: u64,
}

impl<T> Default for Allowed<T> {
    fn default() -> Allowed<T> {
        Allowed {
            table: Table::default(),
            peers: BTreeMap::new(),
            places: 0,
        }
    }
}

impl<T: Clone> Allowed<T> {
    pub fn table(&self) -> &Table<T> {
        &self.table
    }

    /// Gives `prefix` to `peer`, which is known by `id`, and takes it from
    /// who had it.
    pub fn insert(&mut self, prefix: Prefix, id: u64, peer: &T) {
        let place = self.places;
        self.places += 1;
        let new = || Owner {
            peer: peer.clone(),
            id,
            place,
        };
        let family = self.table.family_mut(prefix.address);
        let owner = family.entry(prefix.key(), new);
        let before = (owner.id, owner.place);
        if before != (id, place) {
            *owner = new();
            self.forget(before);
        }
        self.peers.entry(id).or_default().insert(place, prefix);
    }

    /// Takes `prefix` from the peer `id`, if it is its.
    pub fn remove(&mut self, prefix: Prefix, id: u64) {
        let key = prefix.key();
        let family = self.table.family_mut(prefix.address);
        let Some(owner) = family.get(key).filter(|owner| owner.id == id) else {
            return;
        };
        let place = owner.place;
        family.remove(key);
        self.forget((id, place));
    }

    fn forget(&mut self, (id, place): (u64, u64)) {
        if let Some(prefixes) = self.peers.get_mut(&id) {
            prefixes.remove(&place);
            if prefixes.is_empty() {
                self.peers.remove(&id);
            }
        }
    }

    /// Takes `most` prefixes from the peer `id`, or all if it has fewer, and
    /// returns how many. It may have very many.
    pub fn remove_some(&mut self, id: u64, most: usize) -> usize {
        let Some(prefixes) = self.peers.get_mut(&id) else {
            return 0;
        };
        let mut count = 0;
        while count < most {
            let Some((_, prefix)) = prefixes.pop_first() else {
                break;
            };
            self.table.family_mut(prefix.address).remove(prefix.key());
            count += 1;
        }
        if prefixes.is_empty() {
            self.peers.remove(&id);
        }
        count
    }

    /// The prefixes of the peer `id` that came at `from` or later, in the
    /// order they came, each with its place.
    pub fn of(&self, id: u64, from: u64) -> impl Iterator<Item = (u64, Prefix)> + '_ {
        let prefixes = self.peers.get(&id).into_iter();
        prefixes.flat_map(move |all| all.range(from..).map(|(place, prefix)| (*place, *prefix)))
    }
}
