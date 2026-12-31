//! How much a client may ask for, and how much all of them together get.

use crate::request::NEWEST_MINOR;

/// The longest record besides the data of a WRITE: everything around it in the
/// request.
pub const OVERHEAD: usize = 4096;
/// Operations of one request.
pub const OPERATIONS: u32 = 200;
/// Bytes of the name that a client gives a request.
pub const TAG: usize = 128;
/// Bytes of the name of a client or of an owner of opens.
pub const NAME: usize = 1024;
/// Bytes of a reply that is kept for a client that lost it.
pub const KEPT: u32 = 2048;
/// Requests that a client may have under way in one session.
pub const SLOTS: u32 = 64;
/// Sessions of one client.
pub const SESSIONS: usize = 16;
/// Connections of one session.
pub const CONNECTIONS: usize = 16;
/// Clients that have a name and no session yet.
pub const UNCONFIRMED: usize = 1024;
/// Of those, the ones that come from one place.
pub const UNCONFIRMED_BESIDE: usize = 16;
/// Files that one client has open.
pub const OPENS: u32 = 1 << 16;
/// Owners of locks that one client has, and runs of bytes that they have locked.
pub const LOCKS: u32 = 1 << 16;
/// Owners of locks on one file, of all clients. Whoever wants another lock on it
/// is held against each of them.
pub const LOCKERS: u32 = 1 << 12;
/// Bytes that a connection may have sent and nobody has taken yet, as long as it
/// belongs to no session.
pub const WINDOW: u32 = 16 << 10;
/// The minor versions of NFS 4 that the server speaks.
pub const MINORS: core::ops::RangeInclusive<u32> = 1..=NEWEST_MINOR;
/// Smaller requests and replies than this are of no use, whatever the client
/// says it can take.
pub const LEAST_MESSAGE: u32 = 512;

/// The limits that depend on the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes of a file that a READ or a WRITE has at most.
    pub data: u32,
    /// Clients that have a session.
    pub clients: usize,
    /// Bytes that all state takes together.
    pub memory: usize,
    /// Connections, each with its [`WINDOW`] and a request of [`OVERHEAD`].
    pub connections: usize,
    /// Bytes of requests that have arrived and of answers that have not gone.
    pub traffic: usize,
    /// Bytes that connections with a session may have sent beyond their
    /// [`WINDOW`], all of them together.
    pub windows: usize,
    /// The [bits](bit) of the [`MINORS`] that clients may use.
    pub minors: u32,
    /// How long a client that says nothing keeps what it has, in nanoseconds.
    pub lease: u64,
    /// How long clients have to come back after a restart, in nanoseconds.
    pub grace: u64,
}

/// What a connection may take without anybody asking whether there is room.
const CONNECTION: u64 = WINDOW as u64 + OVERHEAD as u64;
const MIB: u64 = 1 << 20;
const SECOND: u64 = 1_000_000_000;

/// What stands for a minor version in [`Limits::minors`]. 0 for one that the
/// server does not speak.
pub fn bit(minor: u32) -> u32 {
    let bit = 1_u32.checked_shl(minor).unwrap_or(0);
    match MINORS.contains(&minor) {
        true => bit,
        false => 0,
    }
}

impl Limits {
    pub const LEASE: u64 = 90 * SECOND;

    /// Those of a machine with this many bytes of memory. All that clients can
    /// have a server keep is less than 2 percent of it: a 128th is for state, and
    /// a 256th each for what is on its way, for what waits in connections and for
    /// the wider windows of those with a session.
    pub fn of(memory: u64) -> Limits {
        let blocks = |share: u64| memory.checked_div(share).unwrap_or(0);
        // A whole number of blocks of files.
        let data = blocks(4096).clamp(8 << 10, MIB) & !4095;
        Limits {
            data: u32::try_from(data).unwrap_or(1 << 20),
            clients: usize::try_from(blocks(MIB).max(64)).unwrap_or(usize::MAX),
            memory: usize::try_from(blocks(128)).unwrap_or(usize::MAX),
            connections: usize::try_from(blocks(256 * CONNECTION).max(32)).unwrap_or(usize::MAX),
            traffic: usize::try_from(blocks(256)).unwrap_or(usize::MAX),
            windows: usize::try_from(blocks(256)).unwrap_or(usize::MAX),
            minors: MINORS.fold(0, |all, minor| all | bit(minor)),
            lease: Limits::LEASE,
            grace: Limits::LEASE,
        }
    }

    /// Whether clients may use this minor version.
    pub fn speaks(&self, minor: u32) -> bool {
        self.minors & bit(minor) != 0
    }

    /// The longest record that a client may send, and the longest it gets.
    pub fn message(&self) -> usize {
        usize::try_from(self.data)
            .unwrap_or(0)
            .saturating_add(OVERHEAD)
    }
}
