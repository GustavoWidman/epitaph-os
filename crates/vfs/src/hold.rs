//! The references that places have to their mounts.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::Deref;

use spin::{Mutex, Once};

use crate::cpus::{self, Heat};
use crate::mount::Mount;
use crate::Path;

/// Keeps a mount alive. Only paths in use keep it busy.
pub(crate) enum Hold {
    /// Counted at the mount itself.
    Whole(Arc<Mount>),
    /// Counted at the share of the CPU that it was made on.
    Part(Arc<Share>),
    /// Shares the namespace's reference while describing a mount.
    Listed(Arc<Entry>),
}

/// Where one CPU counts the holds it makes of one mount.
pub(crate) struct Share {
    mount: Arc<Mount>,
    /// With the counts and the mount they fill 128 bytes, so that no two
    /// shares are in one cache line.
    _fill: [u64; 13],
}

/// The shares of a mount, once it is used a lot. The list of the mounts of a
/// namespace keeps them, see [`Member`], so a mount that is in no tree goes
/// as its last hold does.
#[derive(Default)]
pub(crate) struct Shares {
    heat: Heat,
    each: Once<Box<[Weak<Share>]>>,
}

impl Shares {
    /// A hold made at the share of the CPU the caller is on.
    #[inline]
    fn hold(&self) -> Option<Hold> {
        let share = self.each.get()?.get(cpus::here()?)?.upgrade()?;
        Some(Hold::Part(share))
    }

    /// Counts a use. Reports whether the mount is used a lot and has no
    /// shares.
    #[inline]
    pub fn wanted(&self) -> bool {
        !self.each.is_completed() && self.heat.rises() && cpus::count() > 1
    }

    fn living(&self) -> Vec<Arc<Share>> {
        let each = self.each.get().into_iter().flatten();
        each.filter_map(Weak::upgrade).collect()
    }
}

impl Hold {
    /// Looking up the name of a listed mount is still part of the listing.
    pub fn for_walk(&self) -> Self {
        match self {
            Hold::Listed(entry) => Hold::Listed(entry.clone()),
            _ => self.clone(),
        }
    }

    /// Where the mount is attached. On the way down from a listed one the
    /// mounts below are no busier either.
    pub fn mountpoint(&self) -> Option<Path> {
        match self {
            Hold::Listed(entry) => entry.mount.with_mountpoint(|at| Path {
                mount: at.mount.listed.hold().unwrap_or_else(|| at.mount.clone()),
                dentry: at.dentry.clone(),
            }),
            _ => Mount::mountpoint(self),
        }
    }

    /// The mount, if this was the last use of a reference to it that others
    /// share.
    pub fn into_mount(self) -> Option<Arc<Mount>> {
        match self {
            Hold::Whole(mount) => Some(mount),
            Hold::Part(share) => Arc::into_inner(share).map(|share| share.mount),
            Hold::Listed(entry) => Arc::into_inner(entry).map(|entry| entry.mount),
        }
    }

    /// Whether both are of the same mount.
    #[inline]
    pub fn is_of(&self, mount: &Arc<Mount>) -> bool {
        Arc::ptr_eq(self, mount)
    }
}

impl From<&Arc<Mount>> for Hold {
    fn from(mount: &Arc<Mount>) -> Hold {
        let shared = mount.shares.hold();
        shared.unwrap_or_else(|| Hold::Whole(mount.clone()))
    }
}

impl Clone for Hold {
    #[inline]
    fn clone(&self) -> Hold {
        self.shares.hold().unwrap_or_else(|| match self {
            // A path retained by a reader is a use in its own right.
            Hold::Listed(entry) => Hold::Whole(entry.mount.clone()),
            Hold::Whole(mount) => Hold::Whole(mount.clone()),
            // The mount went out of its tree, and this CPU's share with it.
            Hold::Part(share) => Hold::Part(share.clone()),
        })
    }
}

impl Deref for Hold {
    type Target = Arc<Mount>;

    #[inline]
    fn deref(&self) -> &Arc<Mount> {
        match self {
            Hold::Listed(entry) => &entry.mount,
            Hold::Whole(mount) => mount,
            Hold::Part(share) => &share.mount,
        }
    }
}

/// One reference per mount in the namespace, shared by all readers of
/// the mount table. Readers need no references to the CPU shares.
pub(crate) struct Entry {
    mount: Arc<Mount>,
}

/// The entry of a mount while a list or a reader of one has it. A mount that
/// moves goes back into the list with the same one, as a reader that came
/// before may still have it.
#[derive(Default)]
pub(crate) struct Listed(Mutex<Weak<Entry>>);

impl Listed {
    /// A look at the mount, which does not keep it busy.
    pub fn hold(&self) -> Option<Hold> {
        self.0.lock().upgrade().map(Hold::Listed)
    }

    fn entry(&self, mount: &Arc<Mount>) -> Arc<Entry> {
        let mut known = self.0.lock();
        known.upgrade().unwrap_or_else(|| {
            let mount = mount.clone();
            let entry = Arc::new(Entry { mount });
            *known = Arc::downgrade(&entry);
            entry
        })
    }
}

/// A mount in the list of those of a namespace, with the shares it has.
pub(crate) struct Member {
    entry: Arc<Entry>,
    shares: Vec<Arc<Share>>,
}

impl Member {
    pub fn listed(&self) -> Hold {
        Hold::Listed(self.entry.clone())
    }

    /// Whether CPUs have shares of the mount, which go with this.
    pub fn is_split(&self) -> bool {
        !self.shares.is_empty()
    }

    /// Gives the mount a share for each CPU.
    pub fn split(&mut self) {
        let mount = &self.entry.mount;
        mount.shares.each.call_once(|| {
            let share = || Share {
                mount: mount.clone(),
                _fill: [0; 13],
            };
            self.shares = (0..cpus::count()).map(|_| Arc::new(share())).collect();
            self.shares.iter().map(Arc::downgrade).collect()
        });
    }
}

impl From<Arc<Mount>> for Member {
    /// With the shares the mount still has from another list.
    fn from(mount: Arc<Mount>) -> Member {
        Member {
            shares: mount.shares.living(),
            entry: mount.listed.entry(&mount),
        }
    }
}

impl Deref for Member {
    type Target = Arc<Mount>;

    fn deref(&self) -> &Arc<Mount> {
        &self.entry.mount
    }
}

/// How many references there are to `mount` besides those of its shares and
/// of the list it is in. One that a CPU makes while another one drops one
/// may be missed.
pub(crate) fn holders(mount: &Arc<Mount>) -> usize {
    let shares = mount.shares.living();
    // Each is in the list and, for now, here.
    let of_shares = shares.iter().map(|share| Arc::strong_count(share) - 2);
    of_shares.sum::<usize>() + Arc::strong_count(mount) - shares.len() - 1
}
