//! How much a client may ask for, and how much all of them together get.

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
    /// How long a client that says nothing keeps what it has, in nanoseconds.
    pub lease: u64,
}

const MIB: u64 = 1 << 20;
const SECOND: u64 = 1_000_000_000;

impl Limits {
    pub const LEASE: u64 = 90 * SECOND;

    /// Those of a machine with this many bytes of memory.
    pub fn of(memory: u64) -> Limits {
        let blocks = |share: u64| memory.checked_div(share).unwrap_or(0);
        // A whole number of blocks of files.
        let data = blocks(4096).clamp(8 << 10, MIB) & !4095;
        Limits {
            data: u32::try_from(data).unwrap_or(1 << 20),
            clients: usize::try_from(blocks(MIB).max(64)).unwrap_or(usize::MAX),
            memory: usize::try_from(blocks(64)).unwrap_or(usize::MAX),
            lease: Limits::LEASE,
        }
    }

    /// The longest record that a client may send, and the longest it gets.
    pub fn message(&self) -> usize {
        usize::try_from(self.data)
            .unwrap_or(0)
            .saturating_add(OVERHEAD)
    }
}
