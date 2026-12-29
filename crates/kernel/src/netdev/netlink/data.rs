//! The bytes of a message that waits to be read.
//!
//! A dump of generic netlink may have the keys of a WireGuard interface. So the
//! bytes of all its dumps are wiped before their memory goes back. They are
//! counted, for [`forget_answers`] to know when no thread has any.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use buffer::Bytes;
use order::store_first;
use random::Secret;

use super::{NetlinkSocket, Protocol};
use crate::{
    device::poll,
    namespace,
    time::{self, Instant},
};

/// How many [`Counted`] there are.
static SECRETS: AtomicUsize = AtomicUsize::new(0);
/// No interface has a key any more.
static ARE_GONE: AtomicBool = AtomicBool::new(false);

/// An answer with secrets, from before it is written until it is wiped.
pub(super) struct Counted;

impl Counted {
    /// Of an answer of `protocol`, if it may have any.
    pub fn new(protocol: Protocol) -> Option<Counted> {
        if protocol != Protocol::Generic {
            return None;
        }
        SECRETS.fetch_add(1, Ordering::SeqCst);
        let counted = Counted;
        // Either this sees that the keys are gone, or who took them sees the
        // answer.
        (!ARE_GONE.load(Ordering::SeqCst)).then_some(counted)
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        SECRETS.fetch_sub(1, Ordering::Release);
    }
}

struct Wiped {
    bytes: Secret,
    // Dropped after the bytes are wiped.
    _counted: Counted,
}

#[derive(Clone)]
enum Kind {
    Plain(Bytes),
    /// The first so many of these.
    Wiped(Arc<Wiped>, usize),
}

#[derive(Clone)]
pub(super) struct Data(Kind);

impl Data {
    pub fn plain(data: Bytes) -> Data {
        Data(Kind::Plain(data))
    }

    /// Takes over `data`, which has secrets if it is `counted`.
    pub fn new(data: Vec<u8>, counted: Option<Counted>) -> Data {
        let Some(counted) = counted else {
            return Data::plain(Bytes::from_vec(data));
        };
        let len = data.len();
        let bytes = Secret::new(data);
        let wiped = Wiped {
            bytes,
            _counted: counted,
        };
        Data(Kind::Wiped(Arc::new(wiped), len))
    }

    pub fn as_slice(&self) -> &[u8] {
        match &self.0 {
            Kind::Plain(bytes) => bytes.as_slice(),
            Kind::Wiped(wiped, len) => &wiped.bytes[..*len],
        }
    }

    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// Keeps the first `count` bytes.
    pub fn truncate(&mut self, count: usize) {
        match &mut self.0 {
            Kind::Plain(bytes) => bytes.truncate(count),
            Kind::Wiped(_, len) => *len = count.min(*len),
        }
    }
}

/// Wipes the answers with secrets that wait in any network namespace, after
/// all keys are gone, so that nobody writes another. Fails if somebody still
/// has one at `end`.
pub fn forget_answers(end: Instant) -> Result<(), &'static str> {
    store_first(&ARE_GONE, true);
    let left = end.saturating_duration_since(time::now());
    let is_done = || {
        // Whoever was writing one may queue it at any time.
        SECRETS.load(Ordering::SeqCst) == 0 || {
            let nets = namespace::net::all().unwrap_or_default();
            nets.iter().for_each(|net| {
                super::visit(net, &mut 0, |socket| {
                    socket.forget_answers();
                    true
                });
            });
            false
        }
    };
    match poll(left, is_done) {
        true => Ok(()),
        false => Err("a program is at an answer of generic netlink"),
    }
}

impl NetlinkSocket {
    fn forget_answers(&self) {
        if self.protocol == Protocol::Generic {
            let queue = {
                let mut state = self.state.lock();
                state.bytes = 0;
                core::mem::take(&mut state.queue)
            };
            drop(queue);
        }
    }
}

/// Has answers wiped again.
#[cfg(feature = "ktest")]
pub fn test_go_on() {
    ARE_GONE.store(false, Ordering::SeqCst);
}
