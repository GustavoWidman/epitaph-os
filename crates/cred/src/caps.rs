//! Capabilities, sets of them, and the ones a file carries.

use core::ops::{BitAnd, BitOr, Not};

/// The privileges root's power is split into, by Linux's numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Capability {
    /// Change the owner of any file.
    Chown = 0,
    /// Read, write and search past permission bits.
    DacOverride = 1,
    /// Read files and search directories past permission bits.
    DacReadSearch = 2,
    /// Act as the owner of any file.
    Fowner = 3,
    /// Keep set-ID bits through writes and for groups one is not in.
    Fsetid = 4,
    /// Signal any process.
    Kill = 5,
    /// Change group ids and the supplementary groups.
    Setgid = 6,
    /// Change user ids.
    Setuid = 7,
    /// Drop from the bounding set, set securebits, and add bounding
    /// capabilities to the inheritable set.
    Setpcap = 8,
    LinuxImmutable = 9,
    /// Bind ports below 1024.
    NetBindService = 10,
    NetBroadcast = 11,
    /// Configure the network.
    NetAdmin = 12,
    /// Open raw and packet sockets.
    NetRaw = 13,
    IpcLock = 14,
    IpcOwner = 15,
    SysModule = 16,
    SysRawio = 17,
    SysChroot = 18,
    /// Look into any process.
    SysPtrace = 19,
    SysPacct = 20,
    /// Mount, name the host, and the rest of administration.
    SysAdmin = 21,
    SysBoot = 22,
    SysNice = 23,
    /// Exceed resource limits and raise hard ones.
    SysResource = 24,
    SysTime = 25,
    SysTtyConfig = 26,
    Mknod = 27,
    Lease = 28,
    AuditWrite = 29,
    AuditControl = 30,
    /// Give files capabilities.
    Setfcap = 31,
    MacOverride = 32,
    MacAdmin = 33,
    Syslog = 34,
    WakeAlarm = 35,
    BlockSuspend = 36,
    AuditRead = 37,
    Perfmon = 38,
    Bpf = 39,
    CheckpointRestore = 40,
}

/// The highest capability number.
pub const LAST_CAP: u32 = Capability::CheckpointRestore as u32;

/// A set of capabilities, bit `n` for capability `n`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapSet(u64);

impl CapSet {
    pub const EMPTY: CapSet = CapSet(0);
    pub const FULL: CapSet = CapSet((1 << (LAST_CAP + 1)) - 1);

    /// What the filesystem user's rise to and fall from root moves in and
    /// out of the effective set, `CAP_FS_SET`.
    pub const FILESYSTEM: CapSet = CapSet::of(&[
        Capability::Chown,
        Capability::DacOverride,
        Capability::DacReadSearch,
        Capability::Fowner,
        Capability::Fsetid,
        Capability::LinuxImmutable,
        Capability::Mknod,
        Capability::MacOverride,
    ]);

    pub const fn of(capabilities: &[Capability]) -> CapSet {
        let mut bits = 0;
        let mut index = 0;
        while index < capabilities.len() {
            bits |= 1 << capabilities[index] as u32;
            index += 1;
        }
        CapSet(bits)
    }

    /// The capabilities whose bits are set, leaving out bits past the last
    /// capability.
    pub const fn from_bits(bits: u64) -> CapSet {
        CapSet(bits & CapSet::FULL.0)
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn has(self, capability: Capability) -> bool {
        self.0 & (1 << capability as u32) != 0
    }

    /// The set of capability `number` alone; `None` past the last one.
    pub fn single(number: u64) -> Option<CapSet> {
        (number <= LAST_CAP.into()).then(|| CapSet(1 << number))
    }

    pub const fn is_subset(self, of: CapSet) -> bool {
        self.0 & !of.0 == 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

impl BitOr for CapSet {
    type Output = CapSet;
    fn bitor(self, other: CapSet) -> CapSet {
        CapSet(self.0 | other.0)
    }
}

impl BitAnd for CapSet {
    type Output = CapSet;
    fn bitand(self, other: CapSet) -> CapSet {
        CapSet(self.0 & other.0)
    }
}

impl Not for CapSet {
    type Output = CapSet;
    fn not(self) -> CapSet {
        CapSet(!self.0 & CapSet::FULL.0)
    }
}

/// The extended attribute that holds a file's capabilities.
pub const FILE_CAPS_XATTR: &[u8] = b"security.capability";

/// What the `security.capability` attribute of a file grants its program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileCaps {
    pub permitted: CapSet,
    pub inheritable: CapSet,
    /// The program starts with what it is permitted in effect.
    pub effective: bool,
}

const REVISION_MASK: u32 = 0xff00_0000;
const REVISION_1: u32 = 0x0100_0000;
const REVISION_2: u32 = 0x0200_0000;
const REVISION_3: u32 = 0x0300_0000;
const FLAG_EFFECTIVE: u32 = 1;

impl FileCaps {
    /// Reads a `struct vfs_cap_data` of any revision. `None` for one that
    /// grants nothing here: a malformed one, or one for the root of
    /// another user namespace.
    pub fn parse(data: &[u8]) -> Option<FileCaps> {
        let word = |index: usize| {
            let bytes = data.get(index * 4..index * 4 + 4)?;
            Some(u32::from_le_bytes(bytes.try_into().ok()?))
        };
        let magic = word(0)?;
        let (words, high) = match magic & REVISION_MASK {
            REVISION_1 => (3, false),
            REVISION_2 => (5, true),
            REVISION_3 if word(5)? == 0 => (6, true),
            _ => return None,
        };
        if data.len() != words * 4 {
            return None;
        }
        let set = |low: usize| {
            let high = if high { word(low + 2)? } else { 0 };
            Some(CapSet::from_bits(
                u64::from(word(low)?) | u64::from(high) << 32,
            ))
        };
        Some(FileCaps {
            permitted: set(1)?,
            inheritable: set(2)?,
            effective: magic & FLAG_EFFECTIVE != 0,
        })
    }

    /// Whether `setxattr` takes `data` as an attribute: revision 2 or 3
    /// with its exact size.
    pub fn is_settable(data: &[u8]) -> bool {
        let Some(magic) = data.first_chunk::<4>() else {
            return false;
        };
        let magic = u32::from_le_bytes(*magic);
        if magic & !(REVISION_MASK | FLAG_EFFECTIVE) != 0 {
            return false;
        }
        match magic & REVISION_MASK {
            REVISION_2 => data.len() == 20,
            REVISION_3 => data.len() == 24,
            _ => false,
        }
    }
}
