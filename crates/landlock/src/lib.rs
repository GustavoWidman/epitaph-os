//! Landlock: how a program without privileges limits what it and the
//! programs it starts may do.
//!
//! A program writes a [`Ruleset`], which says what it *handles*, and what
//! stays allowed of that beneath which files and on which ports. A
//! [`Domain`] is the rulesets that a thread took on itself, one on top of
//! the other. Each can only take away: what a thread may do is what every
//! layer allows, and what no layer handles is not Landlock's business.
//!
//! The crate holds the rules and answers questions. A caller says where a
//! file is by listing the directories from it up to the root of the tree,
//! each as an [`Object`], so that host tests check the answers without a
//! filesystem.

#![no_std]

extern crate alloc;

mod domain;
mod refer;
mod ruleset;
mod table;

pub use abi::{LandlockFs as Fs, LandlockNet as Net, LandlockScope as Scope};

pub use self::domain::{Domain, MAX_LAYERS};
pub use self::refer::{Moved, Refer};
pub use self::ruleset::{
    Anchor, Handled, Pin, Ruleset, FILE_RIGHTS, FS_RIGHTS, NET_RIGHTS, SCOPES,
};
pub use self::table::Charge;

pub type Result<T> = core::result::Result<T, abi::Errno>;

/// What tells a file from every other, for as long as something holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Object(pub u64, pub u64);
