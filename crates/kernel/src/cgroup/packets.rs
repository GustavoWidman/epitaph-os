//! Effective packet programs. All sockets made in a group share one pair
//! of lists. Only opening the first socket and changing attachments walk
//! the hierarchy.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU8, Ordering};

use bpf::skb;
use cgroup::devices::{Filter, Hook, Program};
use net::{ip::Datagram, Bytes, Packet};

use super::{with_tree, Id, Tree};
use crate::{
    process,
    sync::{IrqSpinLock, IrqSpinLockGuard},
};

#[derive(Default)]
struct Chain {
    /// Zero for no programs, one for counting alone, two if a program can filter.
    mode: AtomicU8,
    programs: IrqSpinLock<Vec<Arc<Filter>>>,
}

impl Chain {
    fn replace(&self, filters: Vec<Arc<Filter>>) {
        let mode = if filters.is_empty() {
            0
        } else if only_counts(&filters) {
            1
        } else {
            2
        };
        *self.programs.lock() = filters;
        self.mode.store(mode, Ordering::Release);
    }

    fn active(&self) -> bool {
        self.mode.load(Ordering::Acquire) != 0
    }

    fn direct(&self) -> Option<Counts<'_>> {
        if !self.active() {
            return Some(Counts(None));
        }
        let filters = self.programs.lock();
        only_counts(&filters).then_some(Counts(Some(filters)))
    }

    fn allows(&self, data: Data) -> bool {
        let mut allow = true;
        for filter in self.programs.lock().iter() {
            if let Program::Packet(p) = &filter.program {
                // A denial does not suppress another program's accounting.
                allow &= p.allows(&data);
            }
        }
        allow
    }
}

fn only_counts(filters: &[Arc<Filter>]) -> bool {
    filters
        .iter()
        .all(|filter| matches!(&filter.program, Program::Packet(p) if p.only_counts()))
}

struct Counts<'a>(Option<IrqSpinLockGuard<'a, Vec<Arc<Filter>>>>);

#[derive(Default)]
pub struct PacketFilters {
    ingress: Chain,
    egress: Chain,
}

impl PacketFilters {
    pub fn current() -> Arc<Self> {
        let process = process::current().process().clone();
        with_tree(|tree| {
            let id = process.membership().group();
            let dir = tree.handle(id);
            dir.packets
                .call_once(|| {
                    let filters = Self::default();
                    filters
                        .ingress
                        .replace(tree.effective_filters(id, Hook::Ingress));
                    filters
                        .egress
                        .replace(tree.effective_filters(id, Hook::Egress));
                    Arc::new(filters)
                })
                .clone()
        })
    }

    pub fn needs_segments(&self) -> bool {
        self.ingress.mode.load(Ordering::Acquire) == 2
            || self.egress.mode.load(Ordering::Acquire) == 2
    }

    /// Hold the two lists through delivery so a concurrent attachment
    /// cannot turn a count into an unchecked drop. Always take egress first.
    pub fn direct<'a>(&'a self, peer: &'a Self) -> Option<impl FnOnce(usize, usize) + 'a> {
        let out = self.egress.direct()?;
        let input = peer.ingress.direct()?;
        Some(move |packets, bytes| {
            for list in [out, input] {
                if let Some(filters) = list.0 {
                    for filter in filters.iter() {
                        if let Program::Packet(p) = &filter.program {
                            p.count(packets as u64, bytes as u64);
                        }
                    }
                }
            }
        })
    }

    pub fn sender(self: &Arc<Self>) -> Option<Arc<Self>> {
        self.egress.active().then(|| self.clone())
    }

    pub fn receive(&self, datagram: &Datagram) -> bool {
        !self.ingress.active() || self.ingress.allows(Data(&datagram.packet, datagram.end))
    }

    pub fn send(&self, packet: &Packet) -> bool {
        self.egress.allows(Data(packet, packet.len()))
    }
}

pub fn refresh(tree: &Tree, id: Id, hook: Hook) {
    if hook == Hook::Device {
        return;
    }
    for dir in tree.within(id) {
        if let Some(filters) = dir.packets.get() {
            let chain = if hook == Hook::Ingress {
                &filters.ingress
            } else {
                &filters.egress
            };
            chain.replace(tree.effective_filters(dir.id(), hook));
        }
    }
}

struct Data<'a>(&'a Packet, usize);

impl skb::Packet for Data<'_> {
    fn length(&self) -> u32 {
        self.1 as u32
    }
    fn protocol(&self) -> u16 {
        match self.0.front().first().map(|b| b >> 4) {
            Some(4) => 0x0800u16.to_be(),
            Some(6) => 0x86ddu16.to_be(),
            _ => 0,
        }
    }

    fn load(&self, offset: u32, mut into: &mut [u8]) -> bool {
        let mut skip = offset as usize;
        if skip + into.len() > self.1 {
            return false;
        }
        for piece in core::iter::once(self.0.head())
            .chain(self.0.payload.pieces().iter().map(Bytes::as_slice))
        {
            if skip >= piece.len() {
                skip -= piece.len();
                continue;
            }
            let n = into.len().min(piece.len() - skip);
            into[..n].copy_from_slice(&piece[skip..skip + n]);
            into = &mut into[n..];
            if into.is_empty() {
                return true;
            }
            skip = 0;
        }
        false
    }
}
