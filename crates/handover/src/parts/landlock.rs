//! What programs took on themselves with Landlock.

use alloc::vec::Vec;

use crate::{
    section,
    wire::{fields, Field},
};

/// Every `LANDLOCK_ACCESS_FS_*`.
pub const FILES: u64 = (1 << 17) - 1;
/// Every `LANDLOCK_ACCESS_NET_*`.
pub const PORTS: u64 = (1 << 4) - 1;
/// Every `LANDLOCK_SCOPE_*`.
pub const SCOPES: u64 = (1 << 2) - 1;
/// The most layers that a domain has.
pub const LAYERS: usize = 16;

fields! {
    /// What a program takes on itself. It loses these rights but for what the
    /// [`Rules`] allow.
    pub struct Ruleset {
        pub number: u32,
        pub files: u64,
        pub ports: u64,
        /// No rule allows any of these.
        pub scoped: u64,
    }

    /// What stays allowed. There may be several for one ruleset, one after the
    /// other, as each has [so many](Rules::MOST) at the most.
    pub struct Rules {
        pub ruleset: u32,
        pub files: Vec<Beneath>,
        pub ports: Vec<Port>,
    }

    /// `rights` on a file and on all beneath it.
    pub struct Beneath {
        /// The [named file](super::NamedFile).
        pub file: u32,
        pub rights: u64,
    }

    pub struct Port {
        pub port: u16,
        pub rights: u64,
    }

    /// What one call of `landlock_restrict_self` made of a ruleset. It stands
    /// for the domain that has it as its last layer: every call makes another
    /// one.
    pub struct Layer {
        pub number: u32,
        /// The layer around it, whose number is lower, or 0.
        pub outer: u32,
        pub ruleset: u32,
    }
}

impl Rules {
    /// How many of both kinds fit into one section.
    pub const MOST: usize = (section::MOST_BYTES - Self::LEAST) / Beneath::LEAST;
}
