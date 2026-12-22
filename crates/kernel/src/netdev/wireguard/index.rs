//! The indexes that messages name instead of a peer or a key: a random number
//! for each handshake under way and for each key in use.

use alloc::{boxed::Box, collections::BTreeMap, sync::Arc};

use wireguard::transport::Keypair;

use super::peer::Peer;
use crate::{random, sync::IrqSpinLock};

const SHARDS: usize = 64;

/// What an index stands for.
#[derive(Clone)]
pub enum Entry {
    Handshake(Arc<Peer>),
    Key(Arc<Peer>, Arc<Keypair>),
}

impl Entry {
    pub fn peer(&self) -> &Arc<Peer> {
        match self {
            Entry::Handshake(peer) | Entry::Key(peer, _) => peer,
        }
    }
}

/// The indexes of a device. Each packet looks one up, so they are spread
/// over locks.
pub struct Indexes(Box<[IrqSpinLock<BTreeMap<u32, Entry>>]>);

impl Default for Indexes {
    fn default() -> Indexes {
        Indexes((0..SHARDS).map(|_| IrqSpinLock::default()).collect())
    }
}

impl Indexes {
    fn shard(&self, index: u32) -> &IrqSpinLock<BTreeMap<u32, Entry>> {
        &self.0[index as usize % SHARDS]
    }

    pub fn get(&self, index: u32) -> Option<Entry> {
        self.shard(index).lock().get(&index).cloned()
    }

    /// Finds a free one for a handshake with `peer`.
    pub fn reserve(&self, peer: &Arc<Peer>) -> u32 {
        loop {
            let mut index = [0; 4];
            random::fill(&mut index);
            let index = u32::from_ne_bytes(index);
            let mut shard = self.shard(index).lock();
            if let alloc::collections::btree_map::Entry::Vacant(free) = shard.entry(index) {
                free.insert(Entry::Handshake(peer.clone()));
                return index;
            }
        }
    }

    /// Has the index of a handshake stand for the key that came of it.
    pub fn agree(&self, peer: &Arc<Peer>, key: &Arc<Keypair>) {
        let entry = Entry::Key(peer.clone(), key.clone());
        let old = self.shard(key.local()).lock().insert(key.local(), entry);
        drop(old);
    }

    pub fn remove(&self, index: u32) {
        let old = self.shard(index).lock().remove(&index);
        drop(old);
    }
}
