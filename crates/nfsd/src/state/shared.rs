//! Files that are open, each with what all its opens together do to it. What
//! is in the way of one more open is found without a look at all of them, as
//! one client can have very many.

use nfs::{handle::Handle, ops::share};

use super::State;
use crate::Outcome;

/// Kinds of opens: what they do, and what others may not do.
const KINDS: usize = 16;

#[derive(Debug)]
pub(super) struct Shared {
    handle: Handle,
    /// The first open of each kind.
    first: [Option<u32>; KINDS],
    /// Owners of locks on it.
    pub(super) lockers: u32,
}

/// Where an open is among those of its file that are of the same kind.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Link {
    /// The place of the file.
    pub(super) file: u32,
    before: Option<u32>,
    next: Option<u32>,
}

pub(super) fn kind(access: u32, deny: u32) -> u32 {
    access & share::BOTH | (deny & share::BOTH) << 2
}

/// Whether an open of this kind can't be beside one that has this `access` and
/// denies this.
fn is_against(kind: u32, access: u32, deny: u32) -> bool {
    kind >> 2 & access != 0 || kind & share::BOTH & deny != 0
}

impl Shared {
    fn is_unused(&self) -> bool {
        self.first.iter().all(Option::is_none)
    }
}

impl<F: Clone> State<F> {
    fn find_shared(&self, handle: &Handle) -> Option<u32> {
        let mut places = self.handles.find(self.secret.hash(handle));
        places.find(|&place| {
            self.shared
                .get(place)
                .is_some_and(|one| one.handle == *handle)
        })
    }

    /// An open that is in the way of one that has this `access` and denies
    /// this. That at `own` is not.
    pub(super) fn find_against(
        &self,
        handle: &Handle,
        access: u32,
        deny: u32,
        own: Option<u32>,
    ) -> Option<u32> {
        let shared = self.shared.get(self.find_shared(handle)?)?;
        let kinds = (0..).zip(&shared.first);
        let mut against = kinds.filter(|&(kind, _)| is_against(kind, access, deny));
        against.find_map(|(_, &first)| match first {
            Some(first) if own == Some(first) => self.opens.get(first)?.link.next,
            first => first,
        })
    }

    /// Finds the place of a file, or makes one.
    pub(super) fn share(&mut self, handle: &Handle) -> Outcome<u32> {
        if let Some(place) = self.find_shared(handle) {
            return Ok(place);
        }
        self.handles.reserve()?;
        let place = self.shared.insert(Shared {
            handle: *handle,
            first: [None; KINDS],
            lockers: 0,
        })?;
        self.handles.insert(self.secret.hash(handle), place)?;
        Ok(place)
    }

    /// Puts an open in the list of its kind.
    pub(super) fn link(&mut self, place: u32, file: u32) {
        let Some(open) = self.opens.get_mut(place) else {
            return;
        };
        let kind = usize::try_from(kind(open.access, open.deny)).unwrap_or(0);
        let shared = self.shared.get_mut(file);
        let Some(first) = shared.and_then(|one| one.first.get_mut(kind)) else {
            return;
        };
        let next = first.replace(place);
        open.link = Link {
            file,
            before: None,
            next,
        };
        if let Some(next) = next.and_then(|next| self.opens.get_mut(next)) {
            next.link.before = Some(place);
        }
    }

    /// Takes an open out of the list of its kind. Returns the place of the file.
    pub(super) fn unlink(&mut self, place: u32) -> u32 {
        let Some(open) = self.opens.get(place) else {
            return u32::MAX;
        };
        let (link, kind) = (open.link, kind(open.access, open.deny));
        if let Some(next) = link.next.and_then(|next| self.opens.get_mut(next)) {
            next.link.before = link.before;
        }
        match link.before {
            Some(before) => {
                if let Some(before) = self.opens.get_mut(before) {
                    before.link.next = link.next;
                }
            }
            None => {
                let shared = self.shared.get_mut(link.file);
                let kind = usize::try_from(kind).unwrap_or(0);
                if let Some(first) = shared.and_then(|one| one.first.get_mut(kind)) {
                    *first = link.next;
                }
            }
        }
        link.file
    }

    /// Forgets a file that is not open any more.
    pub(super) fn unshare(&mut self, file: u32) {
        let unused = self.shared.get(file).filter(|one| one.is_unused());
        let Some(hash) = unused.map(|one| self.secret.hash(&one.handle)) else {
            return;
        };
        self.handles.remove(hash, file);
        self.shared.remove(file);
    }
}
