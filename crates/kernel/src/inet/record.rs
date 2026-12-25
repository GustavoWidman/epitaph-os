//! The network in the record of the programs that the next kernel goes on with.

use handover::parts::Network;

use super::sent_key;
use crate::time::Instant;

/// What the network leaves, which is at rest since `quiet_since`.
pub fn recorded(quiet_since: Instant) -> Network {
    Network {
        key: sent_key().0,
        quiet_since: quiet_since.as_nanos(),
    }
}
