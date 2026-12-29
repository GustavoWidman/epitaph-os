//! What becomes of the keys when this kernel ends: nobody clears its memory,
//! so all of them are wiped before the next one gets control. Programs, the
//! workers and packets may go on meanwhile.
//!
//! The private key goes first. Whoever shakes hands has it locked, so
//! afterwards no handshake begins or ends, and no session comes of one. Those
//! there are do not seal or open any more once they are out of the lists, and
//! each is gone when the last packet that has it is done.

use alloc::sync::Weak;
use core::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use order::store_first;
use wireguard::transport;

use super::{each_device, Wireguard, DEVICES};
use crate::{
    device::poll,
    netdev::netlink,
    time::{self, Instant},
};

/// How long all of it may take. A million peers need a part of it.
const LIMIT: Duration = Duration::from_secs(1);

static IS_TIME: AtomicBool = AtomicBool::new(false);

/// Whether nobody takes a new key any more. Asked by who has the settings of
/// an interface, which [`forget_keys`] takes afterwards.
pub(super) fn is_time() -> bool {
    IS_TIME.load(Ordering::Acquire)
}

/// Wipes every key that WireGuard interfaces have in any network namespace, and
/// the answers with keys that no program has read. From here on no interface
/// gets one, and packets are dropped. Fails if somebody does not get done with
/// a key.
pub fn forget_keys() -> Result<(), &'static str> {
    store_first(&IS_TIME, true);
    let end = time::now() + LIMIT;
    each_device().try_for_each(|device| device.forget(end))?;
    let is_done = || {
        // One that is just dropped wipes its keys first.
        let is_whole = |device: &Weak<Wireguard>| device.strong_count() != 0;
        !transport::is_any_alive() && DEVICES.lock().values().all(is_whole)
    };
    if !poll(left(end), is_done) {
        return Err("a thread is at work with a key of WireGuard");
    }
    netlink::forget_answers(end)
}

fn left(end: Instant) -> Duration {
    end.saturating_duration_since(time::now())
}

impl Wireguard {
    fn forget(&self, end: Instant) -> Result<(), &'static str> {
        let mut settings = None;
        let is_free = || {
            settings = self.settings.try_lock();
            settings.is_some()
        };
        poll(left(end), is_free);
        let settings = settings.ok_or("a program is at the settings of WireGuard")?;
        *self.identity.write() = None;
        *self.checker.lock() = None;
        for peer in settings.each_peer() {
            peer.forget();
            if left(end).is_zero() {
                return Err("there are too many peers of WireGuard");
            }
        }
        Ok(())
    }
}

/// Has interfaces take keys again.
#[cfg(feature = "ktest")]
pub fn test_go_on() {
    IS_TIME.store(false, Ordering::Release);
    netlink::test_go_on();
}
