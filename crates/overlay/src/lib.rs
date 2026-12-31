//! Overlayfs: several directories shown as one, of which only the topmost
//! changes.
//!
//! The directories are the layers. A name is what the topmost layer that has
//! it says, a directory that several layers have holds what they all have,
//! and a *whiteout*, a character device with number 0, 0, stands for a name
//! that is gone though a layer below has it. A file of a lower layer is
//! copied to the upper one before it changes, with the directories it is in.
//! What the layers hold is laid out as on Linux, so that either kernel
//! mounts what the other wrote.
//!
//! A [`Node`](node::Node) is a file of the overlay. It knows the files it
//! stands for in the layers, its [`Real`](layer::Real) files, and passes on
//! what it is asked to the one that counts. It keeps no contents: they are in
//! the page cache of the layer, and mappings map those pages.
//!
//! # Locks
//!
//! In the order they are taken:
//!
//! 1. `Node::raising` of one node, held while the node is copied up. Nobody
//!    holds those of two nodes: the directories above a file go first, each
//!    on its own.
//! 2. `Shared::changes`, held while names in the upper layer change, and
//!    while a merged listing is made. Who holds it copies nothing up: a
//!    change first copies up what it needs, takes the lock, and starts over
//!    if what it found under it is not copied up.
//! 3. The locks of the filesystems of the layers, first those of the
//!    directories whose names change: see [`vfs::directories`].
//! 4. The spinlocks of a node, the map of nodes and the ring of names, under
//!    which nothing sleeps and no node is let go.
//!
//! So a copy-up and a rename in the opposite direction wait for each other
//! only at `changes`, where neither waits for anything the other holds.

#![no_std]

extern crate alloc;

mod arrive;
mod change;
pub mod layer;
mod leave;
mod listing;
pub mod marks;
mod mount;
pub mod node;
mod open;
pub mod options;
mod raise;
mod rights;
mod search;
mod shared;

pub use arrive::{Around, Arrived, Find};
pub use leave::Needs;
pub use mount::{Overlay, MAX_DEPTH, NAME};
pub use open::View;
pub use shared::forget_names;
