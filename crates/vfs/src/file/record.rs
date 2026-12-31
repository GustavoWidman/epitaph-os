//! Open files with a place in a filesystem on their way to another kernel.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::result::Result;

use abi::OpenFlags;
use cred::Cred;
use handover::{
    parts::{Node, Place},
    Bytes, Why,
};
use landlock::Fs;

use super::{Io, OpenFile};
use crate::{
    same_object, AccessMode, Errno, FileOps, Inode, Listing, MountNs, Path, Told, WriteErrors,
};

impl OpenFile {
    /// Why another kernel cannot have the description again, if it cannot.
    /// This leaves out whom it signals, what it has locked, and what a file
    /// with operations of its own keeps behind those.
    pub fn why_not_left(&self) -> Option<&'static str> {
        let is_lost = |view: &Arc<dyn Inode>| !view.goes_on();
        let is_elsewhere =
            self.view.as_ref().is_some_and(is_lost) || self.is_from_below().is_none();
        is_elsewhere.then_some("a file whose data is elsewhere")
    }

    /// The tree of mounts that ends with the description, unless `move_mount` has
    /// put it into a namespace.
    pub fn tree(&self) -> Option<&Arc<MountNs>> {
        match &self.io {
            Io::Path { tree } => tree.as_ref().filter(|tree| tree.has_mounts()),
            _ => None,
        }
    }

    /// The description, which keeps the `tree` again. `EINVAL` for one that does
    /// more than to name a place.
    pub fn with_tree(mut self, tree: Arc<MountNs>) -> Result<OpenFile, Errno> {
        match &mut self.io {
            Io::Path { tree: own } => *own = Some(tree),
            _ => return Err(Errno::EINVAL),
        }
        Ok(self)
    }

    /// Whether its data were copied since it was opened. `None` if they went
    /// elsewhere in another way.
    fn is_from_below(&self) -> Option<bool> {
        let (Some(own), Some(path)) = (&self.backing, &self.path) else {
            return Some(false);
        };
        let is = |other: Option<Arc<dyn Inode>>| other.is_some_and(|it| same_object(own, &it));
        // The view may not know of the copy yet.
        let file = path.inode();
        if is(file.backing()) {
            return Some(false);
        }
        if is(file.backing_before()) {
            return Some(true);
        }
        let view = self.view.as_ref();
        is(view.and_then(|view| view.backing())).then_some(false)
    }

    /// Whether it maps what its file had before the data were copied.
    pub fn maps_the_old(&self) -> bool {
        self.is_from_below() != Some(false)
    }

    /// Who opened the file by a name.
    pub fn opener(&self) -> Option<&Arc<Cred>> {
        self.opener.as_ref()
    }

    /// The description at `place`, which the one with the number `opener`
    /// opened. Nobody uses it meanwhile.
    pub fn recorded(&self, place: Place, opener: u32) -> Result<Node, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let OpenFile {
            path,
            // Follows from the flags and from what is at the place. Whoever asks
            // for the record has the tree.
            io: _,
            flags: _,
            offset,
            listing,
            // Whoever asks for the record has these.
            attachment: _,
            release_hooks: _,
            unlock: _,
            rights,
            writes,
            created,
            // The caller has the number.
            opener: _,
            // `why_not_left` looks at these.
            backing: _,
            view: _,
            told,
            filesystem_told,
            is_unheard,
        } = self;
        if let Some(why) = self.why_not_left() {
            return Err(Why::Value(why));
        }
        let path = path.as_ref().ok_or(Why::Value("a file without a place"))?;
        let position = offset.get();
        let listed = {
            let listing = listing.try_lock();
            let listing = listing.ok_or(Why::Value("a directory that somebody reads"))?;
            let listing = listing.as_deref().filter(|at| at.offset == position);
            copy_of(listing.map_or(&[], |listing| &listing.after))?
        };
        let filesystem = path.filesystem();
        let unheard = |errors: Option<&WriteErrors>, told: &Told| {
            let error = errors.and_then(|errors| errors.unheard(told));
            error.map_or(0, |error| error as u32)
        };
        Ok(Node {
            place,
            position,
            listed: Bytes(listed),
            opener,
            rights: rights.0,
            is_writer: *writes,
            created: *created,
            is_unheard: *is_unheard,
            is_from_below: self.maps_the_old(),
            errors: [
                unheard(path.inode().lost(), told),
                unheard(filesystem.lost(), filesystem_told),
            ],
        })
    }

    /// The description `left` of what is at `path`, which goes through `ops` if
    /// it is a device. Nobody asks whether it may be opened, and no watch hears
    /// of it. [`OpenFile::hear`] has to follow once all are there.
    pub fn go_on(
        path: Path,
        ops: Option<Arc<dyn FileOps>>,
        flags: OpenFlags,
        opener: Option<Arc<Cred>>,
        left: &Node,
    ) -> Result<OpenFile, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Node {
            place: _,
            position,
            listed,
            opener: _,
            rights,
            is_writer,
            created,
            is_unheard,
            is_from_below,
            errors: _,
        } = left;
        let io = match flags.contains(OpenFlags::O_PATH) {
            true => Io::Path { tree: None },
            false => {
                let access = AccessMode::from_flags(flags)?;
                ops.map_or(Io::Inode(access), |ops| Io::Ops(access, ops))
            }
        };
        let writable = io.access().is_some_and(AccessMode::writable);
        if *is_writer {
            path.start_writing()?;
        }
        if let Some(usage) = path.regular_usage().filter(|_| io.access().is_some()) {
            let undo = |_: &Errno| {
                if *is_writer {
                    path.stop_writing();
                }
            };
            usage.open(writable, flags).inspect_err(undo)?;
        }
        let backing = match io {
            Io::Inode(_) if *is_from_below => path.inode().backing_before(),
            Io::Inode(_) => path.inode().backing(),
            _ => None,
        };
        // From here on the end of the description takes back what was counted.
        let mut file = OpenFile::new(Some(path), io, flags);
        file.writes = *is_writer;
        file.created = *created;
        file.rights = Fs(*rights);
        file.is_unheard = *is_unheard;
        file.backing = backing;
        file.opener = opener;
        file.offset.hold()?.set(*position);
        if !listed.0.is_empty() {
            let listing = Listing {
                after: copy_of(&listed.0).map_err(|_| Errno::ENOMEM)?,
                offset: *position,
                ..Listing::default()
            };
            *file.listing.lock() = Some(Box::new(listing));
        }
        Ok(file)
    }

    /// The file whose pages it maps if that is another one than its own.
    pub fn backing(&self) -> Option<&Arc<dyn Inode>> {
        self.backing.as_ref()
    }

    /// Has the description go through `view`, which its filesystem had for it
    /// alone. Nobody has it yet.
    pub fn through(mut self, view: Arc<dyn Inode>) -> OpenFile {
        self.backing = view.backing();
        self.view = Some(view);
        self
    }

    /// Notes on the file the lost data that others were told of but not the
    /// description `left`, whose next `fsync` tells of it. Does the same for
    /// its filesystem and `syncfs`.
    pub fn lose(&self, left: &Node) -> Result<(), Errno> {
        for (errors, _, error) in self.losses(left) {
            if let (Some(errors), Some(error)) = (errors, error_of(error)?) {
                errors.lost_before(error);
            }
        }
        Ok(())
    }

    /// Whether [`OpenFile::lose`] knows the errors of `left`.
    pub fn check_losses(left: &Node) -> Result<(), Errno> {
        left.errors
            .into_iter()
            .try_for_each(|error| error_of(error).map(drop))
    }

    /// Has the description `left` know of all lost data that it has nothing to
    /// hear of. By then [`OpenFile::lose`] has noted what others have.
    pub fn hear(&self, left: &Node) {
        for (errors, told, error) in self.losses(left) {
            if let (Some(errors), 0) = (errors, error) {
                told.hear(errors);
            }
        }
    }

    fn losses(&self, left: &Node) -> [(Option<&WriteErrors>, &Told, u32); 2] {
        let path = self.path.as_ref();
        let [own, all] = left.errors;
        [
            (path.and_then(|path| path.inode().lost()), &self.told, own),
            (
                path.and_then(|path| path.filesystem().lost()),
                &self.filesystem_told,
                all,
            ),
        ]
    }
}

/// The error with this number, or none for 0.
fn error_of(number: u32) -> Result<Option<Errno>, Errno> {
    if number == 0 {
        return Ok(None);
    }
    let error = u16::try_from(number).ok().and_then(Errno::from_raw);
    error.map(Some).ok_or(Errno::EINVAL)
}

fn copy_of(bytes: &[u8]) -> Result<Vec<u8>, Why> {
    let mut copy = crate::room(bytes.len()).map_err(|_| Why::NoMemory)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}
