//! Changes of the names in a directory.
//!
//! Each shows in the upper layer as one change of it, whatever it takes to
//! ready: what is made where a whiteout is is made in the work directory and
//! takes its place, and what is removed over something in a layer below
//! gives its place to a whiteout.

use alloc::{sync::Arc, vec::Vec};

use vfs::{Acls, Errno, FileType, NewNode, NodeKind, RenameMode, Result, WHITEOUT_DEV};

use crate::{
    layer::Real,
    marks::Mark,
    node::{Body, Node, Place},
    options::Redirect,
    raise::Want,
    shared::Shared,
};

/// The longest path a redirect may be.
const REDIRECT_MAX: usize = 256;

impl Shared {
    /// Whether a layer below that of `dir` has entry `name`, which shows
    /// where the upper one has nothing.
    fn covers(&self, dir: &Body, name: &[u8]) -> Result<bool> {
        for real in &*dir.lower {
            if let Some(found) = real.child(name, self.reader())? {
                return Ok(!self.whiteout(&found, &found.metadata()));
            }
        }
        Ok(false)
    }

    /// Gives what is entry `temporary` of the work directory the name `name`
    /// in `dir`, in place of a whiteout.
    fn put_over(&self, temporary: &[u8], is_dir: bool, dir: &Real, name: &[u8]) -> Result<()> {
        let work = self.writable()?;
        let mode = match is_dir {
            true => RenameMode::Exchange,
            false => RenameMode::Replace,
        };
        let put = self.mounter.rename(work, temporary, dir, name, mode);
        if put.is_err() || is_dir {
            self.clean(temporary);
        }
        put
    }
}

impl Node {
    /// Whether names in the directory may be added: `ENOENT` once it is
    /// gone, and `EEXIST` for a `name` there is.
    fn takes(&self, name: &[u8]) -> Result<()> {
        if self.body().gone {
            return Err(Errno::ENOENT);
        }
        match self.child(name)? {
            Some(_) => Err(Errno::EEXIST),
            None => Ok(()),
        }
    }

    pub fn create_child(&self, name: &[u8], node: NewNode<'_>) -> Result<Arc<Node>> {
        if node.kind == NodeKind::CharDevice(WHITEOUT_DEV) {
            return Err(Errno::EPERM);
        }
        let shared = &self.shared;
        let dir = self.raise(Want::Attributes)?;
        let node = dir.owned(node)?;
        let _changes = shared.changes.lock_killable()?;
        shared.writable()?;
        self.takes(name)?;
        let is_dir = node.kind == NodeKind::Directory;
        let mut opaque = false;
        let real = match shared.mounter.create(&dir, name, node.clone()) {
            Ok(real) => {
                if is_dir && !self.body().lower.is_empty() && !shared.config.lower_may_change() {
                    // Spares lookups below, which would find nothing.
                    opaque =
                        shared.marks && shared.mark_new(&real, Mark::Opaque, b"y", Ok(())).is_ok();
                }
                real
            }
            // Nothing but a whiteout is there.
            Err(Errno::EEXIST) => {
                let (temporary, real) = shared.make(node)?;
                if is_dir {
                    let marked = shared.mark_new(&real, Mark::Opaque, b"y", Err(Errno::EIO));
                    if marked.is_err() {
                        shared.clean(&temporary);
                    }
                    marked?;
                    opaque = true;
                }
                shared.put_over(&temporary, is_dir, &dir, name)?;
                real
            }
            Err(err) => return Err(err),
        };
        let mut body = Body::of_upper(real);
        body.opaque = opaque;
        let node = shared.node(body);
        self.set_child(name, Some(&node));
        Ok(node)
    }

    /// A file that is in no directory, in the filesystem of the upper layer.
    pub fn unnamed_child(&self, node: NewNode<'_>, linkable: bool) -> Result<Arc<Node>> {
        let dir = self.raise(Want::Attributes)?;
        let shared = &self.shared;
        shared.writable()?;
        let node = dir.owned(node)?;
        let real = shared.mounter.create_unnamed(&dir, node, linkable)?;
        Ok(shared.node(Body::of_upper(real)))
    }

    pub fn link_child(&self, name: &[u8], node: &Arc<Node>) -> Result<()> {
        let shared = &self.shared;
        let real = node.raise(Want::Attributes)?;
        let dir = self.raise(Want::Attributes)?;
        let _changes = shared.changes.lock_killable()?;
        shared.writable()?;
        self.takes(name)?;
        let body = node.body();
        if !body.whole {
            // Its names may be in different directories.
            node.set_redirect(true)?;
        }
        if body.came.is_some() {
            self.mark_impure(&dir)?;
        }
        match shared.mounter.link(&real, &dir, name) {
            Ok(()) => {}
            Err(Errno::EEXIST) => {
                let temporary = shared.temporary();
                let work = shared.writable()?;
                shared.mounter.link(&real, work, &temporary)?;
                shared.put_over(&temporary, false, &dir, name)?;
            }
            Err(err) => return Err(err),
        }
        node.update(|body| body.indexed = body.indexed.map(|links| links.saturating_add(1)));
        self.set_child(name, Some(node));
        Ok(())
    }

    /// Whether the names of the file are counted by the index, and it has to
    /// be there before one of them goes away.
    fn wants_index(&self) -> bool {
        let body = self.body();
        let is_dir = self.file_type == FileType::Directory;
        let has_more = |lower: &Real| lower.metadata().nlink > 1;
        self.shared.index.is_some()
            && !is_dir
            && body.upper.is_none()
            && body.lower.first().is_some_and(has_more)
    }

    /// Removes entry `name`, a directory if `is_dir`.
    pub fn remove_child(&self, name: &[u8], is_dir: bool) -> Result<()> {
        if is_dir {
            // One that stays is no reason to copy where it is.
            let _changes = self.shared.changes.lock_killable()?;
            let child = self.child(name)?.ok_or(Errno::ENOENT)?;
            if !child.is_empty()? {
                return Err(Errno::ENOTEMPTY);
            }
        }
        let dir = self.raise(Want::Attributes)?;
        loop {
            let child = {
                let _changes = self.shared.changes.lock_killable()?;
                let child = self.child(name)?.ok_or(Errno::ENOENT)?;
                if !child.wants_index() {
                    return self.remove_now(&dir, name, &child, is_dir);
                }
                child
            };
            child.raise(Want::Attributes)?;
        }
    }

    /// [`Node::remove_child`], with [`Shared::changes`] held.
    fn remove_now(&self, dir: &Real, name: &[u8], child: &Arc<Node>, is_dir: bool) -> Result<()> {
        let shared = &self.shared;
        let work = shared.writable()?;
        match (is_dir, child.file_type == FileType::Directory) {
            (true, false) => return Err(Errno::ENOTDIR),
            (false, true) => return Err(Errno::EISDIR),
            _ => {}
        }
        if is_dir && !child.is_empty()? {
            return Err(Errno::ENOTEMPTY);
        }
        child.link_up(self, name)?;
        let covers = shared.covers(&self.body(), name)?;
        let is_upper = dir.child(name, None)?.is_some();
        let _leaving = child.leaving_upper(self, name);
        match (is_upper, covers) {
            (false, true) => shared.white_out(dir, name, None)?,
            (true, true) => shared.white_out(dir, name, Some(is_dir))?,
            (true, false) if is_dir => match shared.mounter.rmdir(dir, name) {
                // Nothing but whiteouts is left in it.
                Err(Errno::ENOTEMPTY) => {
                    let temporary = shared.temporary();
                    let mode = RenameMode::NoReplace;
                    shared.mounter.rename(dir, name, work, &temporary, mode)?;
                    shared.clean(&temporary);
                }
                removed => removed?,
            },
            (true, false) => shared.mounter.unlink(dir, name)?,
            (false, false) => return Err(Errno::ESTALE),
        }
        self.set_child(name, None);
        child.lost_name(self, name);
        Ok(())
    }

    /// Entry `name` of `dir` is not this file any more.
    fn lost_name(&self, dir: &Node, name: &[u8]) {
        self.unname(dir, name);
        if self.file_type == FileType::Directory {
            self.update(|body| body.gone = true);
            return;
        }
        let body = self.body();
        let Some(links) = body.indexed else {
            if body.upper.is_none() {
                self.update(|body| body.covered = true);
            }
            return;
        };
        let links = links.saturating_sub(1);
        self.update(|body| body.indexed = Some(links));
        let body = self.body();
        if let (0, Some(index), Some(lower)) = (links, &self.shared.index, body.lower.first()) {
            if let Some(origin) = self.shared.origin_of(lower) {
                let _ = self.shared.mounter.unlink(index, &origin.index_name());
            }
        }
    }

    /// Whether the file can go elsewhere: a directory that is merged would
    /// leave behind what is below, unless it says where that is.
    pub(crate) fn can_move(&self) -> bool {
        let body = self.body();
        self.shared.config.redirect == Redirect::On
            || self.file_type != FileType::Directory
            || body.upper.is_some() && body.lower.is_empty()
    }

    /// The entry that is to move, and the one there is where it goes. The
    /// caller holds [`Shared::changes`].
    fn to_move(
        &self,
        old_name: &[u8],
        new_dir: &Arc<Node>,
        new_name: &[u8],
        mode: RenameMode,
    ) -> Result<(Arc<Node>, Option<Arc<Node>>)> {
        let exchange = mode == RenameMode::Exchange;
        let old = self.child(old_name)?.ok_or(Errno::ENOENT)?;
        let new = new_dir.child(new_name)?;
        if mode.spares_target() && new.is_some() {
            return Err(Errno::EEXIST);
        }
        if exchange && new.is_none() {
            return Err(Errno::ENOENT);
        }
        let moves_too = new.as_ref().filter(|_| exchange);
        if !old.can_move() || moves_too.is_some_and(|new| !new.can_move()) {
            return Err(Errno::EXDEV);
        }
        Ok((old, new))
    }

    pub fn move_child(
        &self,
        old_name: &[u8],
        new_dir: &Arc<Node>,
        new_name: &[u8],
        mode: RenameMode,
    ) -> Result<()> {
        if matches!(mode, RenameMode::Whiteout { .. }) {
            return Err(Errno::EINVAL);
        }
        let exchange = mode == RenameMode::Exchange;
        let found = || self.to_move(old_name, new_dir, new_name, mode);
        {
            // Nothing is copied for a move that cannot be.
            let _changes = self.shared.changes.lock_killable()?;
            found()?;
        }
        self.raise(Want::Attributes)?;
        new_dir.raise(Want::Attributes)?;
        loop {
            let missing = {
                let _changes = self.shared.changes.lock_killable()?;
                let (old, new) = found()?;
                let wants = |node: &Arc<Node>| node.body().upper.is_none();
                let target = new.clone().filter(|new| match exchange {
                    true => wants(new),
                    false => new.wants_index(),
                });
                match Some(old.clone()).filter(wants).or(target) {
                    Some(missing) => missing,
                    None => {
                        let moved = Moved {
                            dir: new_dir,
                            name: new_name,
                            node: new.as_ref(),
                        };
                        return self.move_now(old_name, &old, &moved, exchange);
                    }
                }
            };
            missing.raise(Want::Attributes)?;
        }
    }

    /// [`Node::move_child`], with [`Shared::changes`] held and the files in
    /// the upper layer.
    fn move_now(&self, old_name: &[u8], old: &Arc<Node>, to: &Moved, exchange: bool) -> Result<()> {
        let shared = &self.shared;
        shared.writable()?;
        let upper_of = |node: &Node| node.body().upper.clone().ok_or(Errno::ESTALE);
        let (from_dir, to_dir) = (upper_of(self)?, upper_of(to.dir)?);
        let old_is_dir = old.file_type == FileType::Directory;
        old.link_up(self, old_name)?;
        if let Some(new) = to.node {
            new.link_up(to.dir, to.name)?;
            if !exchange && new.file_type == FileType::Directory {
                if !new.is_empty()? {
                    return Err(Errno::ENOTEMPTY);
                }
                to.dir.clear(&to_dir, to.name, new)?;
            }
        }
        let over_whiteout = to.node.is_none()
            && to_dir
                .child(to.name, None)?
                .is_some_and(|there| shared.whiteout(&there, &there.metadata()));
        let mut leaves_whiteout = false;
        let mode = if exchange {
            RenameMode::Exchange
        } else if shared.covers(&self.body(), old_name)? {
            match over_whiteout {
                true => RenameMode::Exchange,
                false => RenameMode::Whiteout {
                    replace: true,
                    uid: shared.owner.0,
                    gid: shared.owner.1,
                },
            }
        } else if old_is_dir && over_whiteout {
            leaves_whiteout = true;
            RenameMode::Exchange
        } else {
            RenameMode::Replace
        };
        let same_dir = core::ptr::eq(self, &**to.dir);
        old.ready_to_move(to.dir, &to_dir, same_dir)?;
        if let Some(new) = to.node.filter(|_| exchange) {
            new.ready_to_move(self, &from_dir, same_dir)?;
        }
        let replaced = to.node.filter(|_| !exchange);
        let _leaving = replaced.and_then(|replaced| replaced.leaving_upper(to.dir, to.name));
        shared
            .mounter
            .rename(&from_dir, old_name, &to_dir, to.name, mode)?;
        if leaves_whiteout {
            let _ = shared.mounter.unlink(&from_dir, old_name);
        }
        match to.node {
            Some(new) if exchange => {
                to.dir.set_child(to.name, Some(old));
                self.set_child(old_name, Some(new));
            }
            replaced => {
                self.set_child(old_name, None);
                to.dir.set_child(to.name, Some(old));
                if let Some(replaced) = replaced {
                    replaced.lost_name(to.dir, to.name);
                }
            }
        }
        Ok(())
    }

    /// Puts an empty directory in the place of `child`, entry `name` of the
    /// upper directory `dir`, if whiteouts are left in that.
    fn clear(&self, dir: &Real, name: &[u8], child: &Node) -> Result<()> {
        let shared = &self.shared;
        let body = child.body();
        let Some(upper) = &body.upper else {
            return Ok(());
        };
        if upper.list(None)?.is_empty() {
            return Ok(());
        }
        let meta = upper.inode.metadata();
        let (temporary, empty) = shared.make(NewNode {
            kind: NodeKind::Directory,
            perm: meta.perm,
            uid: meta.uid,
            gid: meta.gid,
            acls: Acls::default(),
        })?;
        let marked = shared.mark_new(&empty, Mark::Opaque, b"y", Err(Errno::EIO));
        if marked.is_err() {
            shared.clean(&temporary);
        }
        marked?;
        shared.put_over(&temporary, true, dir, name)?;
        child.update(|body| body.upper = Some(empty));
        Ok(())
    }

    /// Writes down what keeps the file what it is once it is in `dir`, whose
    /// upper directory is `upper_dir`.
    fn ready_to_move(&self, dir: &Node, upper_dir: &Real, same_dir: bool) -> Result<()> {
        let body = self.body();
        let is_dir = self.file_type == FileType::Directory;
        if body.came.is_some() {
            dir.mark_impure(upper_dir)?;
        }
        if is_dir && !body.lower.is_empty() || !body.whole {
            return self.set_redirect(!same_dir);
        }
        if is_dir && !body.opaque && !dir.body().lower.is_empty() {
            let upper = body.upper.as_ref().ok_or(Errno::ESTALE)?;
            let marked = self
                .shared
                .set_mark(upper, Mark::Opaque, b"y", Err(Errno::EXDEV));
            marked.map_err(|_| Errno::EXDEV)?;
            self.update(|body| body.opaque = true);
        }
        Ok(())
    }

    /// Has the file, which is in the upper layer, say which name it has in
    /// those below: from the root if it goes to another directory.
    fn set_redirect(&self, moves: bool) -> Result<()> {
        let body = self.body();
        let is_dir = self.file_type == FileType::Directory;
        let has_more = |lower: &Real| lower.metadata().nlink > 1;
        let absolute = moves || !is_dir && body.lower.first().is_some_and(has_more);
        let known = body.redirect.as_ref();
        if known.is_some_and(|known| !absolute || known.starts_with(b"/")) {
            return Ok(());
        }
        let redirect = match absolute {
            true => self.path_below()?,
            false => self.place().ok_or(Errno::ESTALE)?.name.into_vec(),
        };
        let upper = body.upper.as_ref().ok_or(Errno::ESTALE)?;
        let marked = self
            .shared
            .set_mark(upper, Mark::Redirect, &redirect, Err(Errno::EXDEV));
        marked.map_err(|_| Errno::EXDEV)?;
        self.update(|body| body.redirect = Some(redirect));
        Ok(())
    }

    /// The path the file has in the layers below, from their roots. `EXDEV`
    /// if it is too long to be written down: then who moves the file has to
    /// copy it.
    fn path_below(&self) -> Result<Vec<u8>> {
        // The last component first.
        let mut names: Vec<Vec<u8>> = Vec::new();
        let mut len = 0;
        let mut place = self.place();
        let mut redirect = self.body().redirect.clone();
        while let Some(Place { dir, name }) = place {
            let name = redirect.unwrap_or(name.into_vec());
            let whole = name.starts_with(b"/");
            len += name.len() + usize::from(!whole);
            if len > REDIRECT_MAX {
                return Err(Errno::EXDEV);
            }
            names.push(name);
            if whole {
                break;
            }
            redirect = dir.body().redirect.clone();
            place = dir.place();
        }
        let mut path = Vec::with_capacity(len);
        for name in names.iter().rev() {
            if !name.starts_with(b"/") {
                path.push(b'/');
            }
            path.extend_from_slice(name);
        }
        Ok(path)
    }
}

/// Where a file is moved to, and what is there.
struct Moved<'a> {
    dir: &'a Arc<Node>,
    name: &'a [u8],
    node: Option<&'a Arc<Node>>,
}
