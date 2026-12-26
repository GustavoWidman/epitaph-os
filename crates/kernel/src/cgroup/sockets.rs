//! The programs of control groups that see sockets being made, bound,
//! connected, sent from and closed. A socket keeps to the programs of the
//! group it was made in, as it does with those that see its packets.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use abi::Errno;
use bpf::socket::{Address, Context, Fields, Kind, Socket};
use cgroup::devices::{Filter, Hook, Program};

use super::{Id, Tree};
use crate::sync::IrqSpinLock;

/// Whether any group ever had such a program.
static USED: AtomicBool = AtomicBool::new(false);

const KINDS: [Kind; 8] = [
    Kind::Create,
    Kind::Release,
    Kind::Bind4,
    Kind::Bind6,
    Kind::Connect4,
    Kind::Connect6,
    Kind::Send4,
    Kind::Send6,
];

pub(super) fn mark_used() {
    USED.store(true, Ordering::Release);
}

/// Whether there is a reason to look at the lists of a group at all.
#[inline]
pub fn watches_sockets() -> bool {
    USED.load(Ordering::Relaxed)
}

type Filters = Arc<[Arc<Filter>]>;

/// The programs of a group and of those above it, for each kind of event.
#[derive(Default)]
pub struct Events {
    /// A bit for each kind that has any.
    active: AtomicU32,
    lists: IrqSpinLock<[Option<Filters>; KINDS.len()]>,
}

/// What the programs let a bind do.
pub struct Bound {
    pub address: Address,
    /// It may take a port below the first unprivileged one.
    pub any_port: bool,
}

impl Events {
    pub(super) fn fill(&self, tree: &Tree, id: Id) {
        for kind in KINDS {
            self.replace(kind, tree.effective_filters(id, Hook::Socket(kind)));
        }
    }

    /// Call it with the hierarchy, so that the last change is the one kept.
    pub(super) fn replace(&self, kind: Kind, filters: Vec<Arc<Filter>>) {
        let bit = 1 << kind as u32;
        let list = (!filters.is_empty()).then(|| Filters::from(filters));
        match list {
            Some(_) => self.active.fetch_or(bit, Ordering::Release),
            None => self.active.fetch_and(!bit, Ordering::Release),
        };
        let old = {
            let mut lists = self.lists.lock();
            core::mem::replace(&mut lists[kind as usize], list)
        };
        drop(old);
    }

    #[inline]
    pub fn has(&self, kind: Kind) -> bool {
        self.active.load(Ordering::Acquire) & 1 << kind as u32 != 0
    }

    pub(super) fn has_any(&self) -> bool {
        self.active.load(Ordering::Acquire) != 0
    }

    /// Runs every program, whatever the others say. Gives all the results
    /// together.
    fn run(&self, kind: Kind, context: &mut Context) -> Result<u32, Errno> {
        let filters = self.lists.lock()[kind as usize].clone();
        let mut results = 0;
        for filter in filters.iter().flat_map(|filters| filters.iter()) {
            if let Program::Socket(program) = &filter.program {
                results |= program.run(context);
            }
        }
        match context.outcome {
            0 => Ok(results),
            // A number that is no error stands for one all the same.
            outcome => Err(u16::try_from(-i64::from(outcome))
                .ok()
                .and_then(Errno::from_raw)
                .unwrap_or(Errno::EPERM)),
        }
    }

    /// The interface, the mark and the priority that `socket`, which is
    /// about to be made, is to have.
    pub fn make(&self, socket: &Socket) -> Result<[u32; 3], Errno> {
        let mut fields = socket.encode();
        let own = fields;
        let mut context = Context::new(Fields::Socket(&mut fields), &own);
        self.run(Kind::Create, &mut context)?;
        Ok(Socket::changed(&fields))
    }

    /// Nothing keeps a socket from being closed.
    pub fn release(&self, socket: &Socket) {
        let mut fields = socket.encode();
        let own = fields;
        let mut context = Context::new(Fields::Socket(&mut fields), &own);
        let _ = self.run(Kind::Release, &mut context);
    }

    /// What the programs make of the address that `socket` is used with.
    pub fn use_address(
        &self,
        kind: Kind,
        address: Address,
        socket: &Socket,
    ) -> Result<Bound, Errno> {
        let mut fields = address.encode();
        let own = socket.encode();
        let mut context = Context::new(Fields::Address(&mut fields), &own);
        let results = self.run(kind, &mut context)?;
        let (to, source) = address.changed(&fields);
        Ok(Bound {
            address: Address {
                address: to,
                source,
                ..address
            },
            any_port: results & 2 != 0,
        })
    }
}
