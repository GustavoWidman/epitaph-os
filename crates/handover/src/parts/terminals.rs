//! What a pseudo-terminal has besides what every terminal has, and the devpts
//! that has its name.

use super::{Node, Owned, Terminal};
use crate::wire::{fields, Bytes};

/// The type of the [`super::KernelFilesystem`] that each [`Devpts`] is.
pub const DEVPTS: &[u8] = b"devpts";

fields! {
    /// What a devpts has besides its options.
    pub struct Devpts {
        pub filesystem: u32,
        pub root: Owned,
        pub ptmx: Owned,
        /// It was mounted in the first mount namespace, so it may make the last
        /// terminals that there is room for.
        pub has_reserve: bool,
    }

    pub struct PseudoTerminal {
        /// The [`super::Terminal`] that it is.
        pub terminal: u32,
        /// The devpts that made it, where its number stays taken.
        pub filesystem: u32,
        pub index: u32,
        /// Its file there. Nothing once its master is closed.
        pub node: Option<Owned>,
        /// `TIOCSPTLCK`.
        pub is_locked: bool,
        /// `TIOCPKT`: the master reads a status byte first.
        pub has_packets: bool,
        /// `TIOCPKT_*` that the master has yet to read.
        pub news: u8,
        /// Somebody had it open, and nobody has any more.
        pub is_left: bool,
        /// What the master has yet to read, and the column behind that.
        pub output: Bytes,
        pub column: u32,
    }

    /// The other end of a pseudo-terminal, which one open file is.
    pub struct Master {
        /// The opening of a `ptmx`.
        pub node: Node,
        pub terminal: u32,
    }
}

/// The major number of all pseudo-terminals.
const MAJOR: u64 = 136;

impl PseudoTerminal {
    /// The device number of the one with this `index` in its devpts, as `stat`
    /// shows it.
    pub fn device(index: u32) -> u64 {
        let index = u64::from(index);
        index & 0xff | MAJOR << 8 | (index & !0xff) << 12
    }
}

impl Terminal {
    /// Whether its other end is a file, and no line or screen.
    pub fn is_pseudo(&self) -> bool {
        self.device & 0xffff_f000_000f_ff00 == MAJOR << 8
    }
}
