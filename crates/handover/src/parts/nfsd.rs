//! Servers of NFS: how each is set up, who its clients are, and what those have
//! open and locked. Clients know most of it by names that have its place in
//! them, so everything keeps that.

use alloc::vec::Vec;

use crate::{
    section,
    wire::{choices, fields, Bytes, Field},
};

fields! {
    /// The server of a network namespace, or how the next one there is to be.
    /// All others name it by the namespace.
    pub struct NfsServer {
        pub net: u32,
        /// Clients may use version 4 at all, and its minor versions, a bit for
        /// each.
        pub has_version: bool,
        pub minors: u32,
        /// In seconds.
        pub lease: u32,
        pub grace: u32,
        pub listeners: Vec<NfsServerListener>,
        /// The kinds of questions that a program has had open to answer, a bit
        /// for each, in the order in which `/proc/net/rpc` has them. Of the
        /// others nothing is to be found, and nobody waits for that.
        pub answered: u32,
        /// What `/proc/net/rpc/nfsd` counts: connections, records, pings,
        /// requests, those refused, those of strangers, files that were gone,
        /// and bytes read and written.
        pub counts: [u64; 9],
        /// How often each operation was asked for, by its number.
        pub operations: Vec<u64>,
        pub running: Option<NfsRunningServer>,
    }

    pub struct NfsServerListener {
        pub socket: u32,
        /// The open file of the program that made it, or 0 for one that the
        /// server made.
        pub file: u32,
    }

    pub struct NfsRunningServer {
        pub workers: u32,
        /// What it calls itself.
        pub name: Bytes,
        /// Its hashes are made with this, also those that tell the requests of a
        /// client apart.
        pub secret: [u64; 2],
        /// Goes into the names of states, and the last number that one got.
        pub instance: u32,
        pub serial: u32,
        /// The last number of an owner of locks.
        pub number: u64,
        /// It is the same as long as nothing is lost that clients wrote.
        pub verifier: [u8; 8],
        pub grace: NfsServerGrace,
        /// None if nobody keeps the names of its clients.
        pub list: Option<NfsClientList>,
    }

    /// How long clients may take back what they had before the server restarted,
    /// in nanoseconds.
    pub struct NfsServerGraceTime {
        pub left: u64,
        /// The same however many still take something back.
        pub most: u64,
    }

    /// The file `cld`, over which a program is asked to keep the names of
    /// clients.
    pub struct NfsClientList {
        pub inode: u64,
        /// The form of the messages, and the number of the last one.
        pub version: u8,
        pub number: u32,
    }

    /// Clients of one server, in the order of their places, and names of others.
    /// There may be several sections for one server, one after the other.
    pub struct NfsServerClients {
        pub net: u32,
        pub clients: Vec<NfsServerClient>,
        /// Those who may take back what they had before the server restarted, in
        /// the order of their names.
        pub before: Vec<NfsServerName>,
        /// Those who are to go off the list of clients.
        pub leaving: Vec<Bytes>,
    }

    pub struct NfsServerName {
        pub name: Bytes,
        /// It has back all that it wants.
        pub is_done: bool,
    }

    pub struct NfsServerClient {
        /// What it is told that it is. The lower half is its place.
        pub id: u64,
        pub name: Bytes,
        pub verifier: [u8; 8],
        /// Where it introduced itself from, as IPv6 has it, and with which user
        /// and group.
        pub address: [u8; 16],
        pub user: Option<[u32; 2]>,
        /// It takes nothing back any more.
        pub has_reclaimed: bool,
        /// Its name may be on the list.
        pub may_be_listed: bool,
        /// The number of its last request for a session, and what it was told.
        pub sequence: u32,
        pub answer: Option<NfsServerAnswer>,
    }

    pub struct NfsServerOpened {
        pub id: [u8; 16],
        pub sequence: u32,
        pub flags: u32,
        pub fore: NfsServerChannel,
        pub back: NfsServerChannel,
    }

    /// The limits of one direction of a session (`channel_attrs4`).
    pub struct NfsServerChannel {
        pub most_request: u32,
        pub most_reply: u32,
        pub most_kept: u32,
        pub most_operations: u32,
        pub slots: u32,
    }

    /// A session of a client. They are in the order of their places.
    pub struct NfsServerSession {
        pub net: u32,
        /// It begins with its place.
        pub id: [u8; 16],
        /// The place of its client.
        pub client: u32,
        pub fore: NfsServerChannel,
        /// Calls back go to this program at the client.
        pub program: u32,
        pub slots: Vec<NfsServerSlot>,
    }

    /// The last request of a slot.
    pub struct NfsServerSlot {
        pub sequence: u32,
        /// There was one.
        pub was_used: bool,
        /// Its hash.
        pub request: u64,
        /// The answer, if the client may ask for it again.
        pub kept: Option<Bytes>,
    }

    /// What clients of one server have open and locked. There may be several
    /// sections for one, one after the other.
    pub struct NfsServerOpens {
        pub net: u32,
        /// In the order of their places.
        pub opens: Vec<NfsServerOpen>,
        /// The same.
        pub owners: Vec<NfsServerLockOwner>,
        /// In the order of the numbers of their owners, and of their bytes.
        pub locks: Vec<NfsServerLock>,
        pub revoked: Vec<NfsServerRevoked>,
    }

    pub struct NfsServerOpen {
        pub place: u32,
        /// The place of the client.
        pub client: u32,
        /// What the client calls its state by.
        pub serial: u32,
        pub sequence: u32,
        pub owner: Bytes,
        pub handle: Bytes,
        /// The open files to read and to write, which may be one. 0 for what it
        /// is not open for. No program has them.
        pub files: [u32; 2],
        /// A bit for each kind of open that was asked for. The number of a kind
        /// has what it is for in its lower two bits, and what others may not do
        /// in the next two: 1 to read, 2 to write.
        pub kinds: u32,
    }

    /// An owner of locks on the file of an open.
    pub struct NfsServerLockOwner {
        pub place: u32,
        /// The place of the open.
        pub open: u32,
        pub serial: u32,
        pub sequence: u32,
        pub owner: Bytes,
        /// What its locks are found by. It is the same with each open of the
        /// file that the owner came by.
        pub number: u64,
    }

    /// Bytes that an owner has locked. The locks of programs are in
    /// [`super::Locks`].
    pub struct NfsServerLock {
        pub number: u64,
        pub first: u64,
        pub last: u64,
        pub is_exclusive: bool,
    }

    /// A state that an administrator took from a client, which has not said that
    /// it knows.
    pub struct NfsServerRevoked {
        pub client: u32,
        pub place: u32,
        pub serial: u32,
    }

    /// A connection of a client, in the order of their sockets.
    pub struct NfsServerConnection {
        pub net: u32,
        /// No program has a file for it.
        pub socket: u32,
        /// In the order of their places.
        pub sessions: Vec<NfsServerBinding>,
        /// How many bytes of requests were taken out of the socket and not
        /// carried out.
        pub waiting: u32,
    }

    pub struct NfsServerBinding {
        /// The place of the session.
        pub session: u32,
        /// The server may call back over it.
        pub calls_back: bool,
    }
}

choices! {
    pub enum NfsServerGrace {
        0 => Over,
        1 => Open(NfsServerGraceTime),
        /// It is over, and whoever has the names is still to hear of it.
        2 => Ending,
    }

    /// What a client was told that asked for a session.
    pub enum NfsServerAnswer {
        1 => Session(NfsServerOpened),
        /// A status of NFS.
        2 => Failed(u32),
    }
}

/// The longest name of a client or an owner.
const NAME: usize = 1024;

/// How many things fit into a section that has `least` bytes besides, if each
/// has `len` at most.
const fn fitting(least: usize, len: usize) -> usize {
    (section::MOST_BYTES - least) / len
}

impl NfsServer {
    /// Places are below this.
    pub const PLACES: u32 = 1 << 31;
    /// Kinds of questions.
    pub const QUESTIONS: u32 = 4;
    /// The longest name of a client or an owner.
    pub const LONGEST_NAME: usize = NAME;
}

impl NfsServerClient {
    pub fn place(&self) -> u32 {
        self.id as u32
    }
}

impl NfsServerClients {
    /// How many clients and names together fit into one section.
    pub const MOST: usize = {
        let largest = NfsServerClient::LEAST + 2 * u32::LEAST + NfsServerOpened::LEAST;
        fitting(Self::LEAST, largest + NAME)
    };
}

impl NfsServerSession {
    pub fn place(&self) -> u32 {
        let [a, b, c, d, ..] = self.id;
        u32::from_be_bytes([a, b, c, d])
    }
}

impl NfsServerOpen {
    /// The longest handle.
    pub const HANDLE: usize = 128;

    /// What it is open for: 1 to read, 2 to write.
    pub fn access(&self) -> u32 {
        let kinds = (0..16).filter(|kind| self.kinds >> kind & 1 != 0);
        kinds.fold(0, |all, kind| all | kind) & 3
    }
}

impl NfsServerOpens {
    /// How many of all kinds together fit into one section.
    pub const MOST: usize = {
        let largest = NfsServerOpen::LEAST + NAME + NfsServerOpen::HANDLE;
        fitting(Self::LEAST, largest)
    };
}
