//! Looking a name up in the layers.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use vfs::{Errno, FileType, Result};

use crate::{
    layer::{Layer, Real},
    marks::{Mark, Origin},
    node::{Body, Came},
    options::Verity,
    shared::Shared,
};

/// The header of a metacopy mark with a digest: the version, the length, the
/// flags and the algorithm.
const DIGEST_HEADER: usize = 4;

/// What the search for one name learned from the layers it went through.
struct Search<'a> {
    shared: &'a Shared,
    /// The name in the next layer: an entry of the directory, or a path from
    /// the root of the layer if it starts with a slash.
    name: Vec<u8>,
    is_dir: bool,
    opaque: bool,
    marked: bool,
    /// Nothing below counts.
    stop: bool,
    /// Nothing is below the next layer.
    last: bool,
    redirected: bool,
    /// The last file found has its data further below.
    metacopy: bool,
    /// The last redirect was a path from the root.
    absolute: bool,
}

impl Search<'_> {
    /// Looks the name up in the layer of `base`, which is the directory the
    /// name is in, or the root of the layer for a path.
    fn layer(&mut self, base: &Real) -> Result<Option<Real>> {
        if self.name.first() != Some(&b'/') {
            return self.entry(base, 0, self.name.len());
        }
        // Counted from the end: a redirect changes what is before.
        let mut rest = self.name.len() - 1;
        let mut at = base.clone();
        loop {
            let start = self.name.len() - rest;
            let len = self.name[start..].iter().position(|&byte| byte == b'/');
            let len = len.unwrap_or(rest);
            let found = self.entry(&at, start, start + len)?;
            if len == rest {
                return Ok(found);
            }
            let Some(found) = found else {
                return Ok(None);
            };
            at = found;
            rest -= len + 1;
        }
    }

    /// Looks up the component of the name from `start` to `end` in `base`.
    fn entry(&mut self, base: &Real, start: usize, end: usize) -> Result<Option<Real>> {
        let shared = self.shared;
        let last_component = end == self.name.len();
        let Some(found) = base.child(&self.name[start..end], shared.reader())? else {
            return Ok(None);
        };
        let meta = found.metadata();
        if shared.whiteout(&found, &meta) {
            (self.stop, self.opaque) = (true, true);
            return Ok(None);
        }
        if last_component && self.metacopy && meta.file_type != FileType::Regular {
            self.stop = true;
            return Ok(None);
        }
        if meta.is_dir() {
            if shared.roots.contains(&found.address()) {
                return Err(Errno::ELOOP);
            }
            self.is_dir |= last_component;
            if self.last {
                return Ok(Some(found));
            }
            match shared.mark(&found, Mark::Opaque).as_deref() {
                Some(b"x") if last_component && found.layer.at != 0 => {
                    self.marked = true;
                    found.layer.marked.store(true, Ordering::Relaxed);
                }
                Some(b"y") => {
                    self.stop = true;
                    self.opaque |= last_component;
                    return Ok(Some(found));
                }
                _ => {}
            }
        } else {
            if self.is_dir || !last_component {
                self.stop = true;
                return Ok(None);
            }
            self.metacopy = meta.file_type == FileType::Regular
                && shared.mark(&found, Mark::Metacopy).is_some();
            self.stop = !self.metacopy;
            if !self.metacopy || self.last {
                return Ok(Some(found));
            }
        }
        self.redirect(&found, start, end)?;
        Ok(Some(found))
    }

    /// Follows the redirect of `found`, the component of the name from
    /// `start` to `end`, if it has one.
    fn redirect(&mut self, found: &Real, start: usize, end: usize) -> Result<()> {
        self.absolute = false;
        let Some(redirect) = redirect_of(self.shared, found)? else {
            return Ok(());
        };
        let rest = &self.name[end..];
        self.name = match redirect.first() {
            Some(b'/') => {
                // What is above this component may have been opaque.
                (self.absolute, self.stop) = (true, false);
                [&redirect[..], rest].concat()
            }
            _ => [&self.name[..start], &redirect, rest].concat(),
        };
        self.redirected = true;
        Ok(())
    }

    /// `EPERM` if what was found leads elsewhere and the mount does not
    /// follow it: who wrote the layer could name what nobody may read.
    fn may_follow(&self) -> Result<()> {
        let config = &self.shared.config;
        match self.metacopy && !config.metacopy || self.redirected && !config.follows_redirects() {
            true => Err(Errno::EPERM),
            false => Ok(()),
        }
    }
}

/// The name `real` has in the layers below, if it is another one.
fn redirect_of(shared: &Shared, real: &Real) -> Result<Option<Vec<u8>>> {
    let Some(redirect) = shared.mark(real, Mark::Redirect) else {
        return Ok(None);
    };
    let valid = match redirect.strip_prefix(b"/") {
        Some(path) => path
            .split(|&byte| byte == b'/')
            .all(|name| !name.is_empty()),
        None => !redirect.is_empty() && !redirect.contains(&b'/'),
    };
    match valid && !redirect.contains(&0) {
        true => Ok(Some(redirect)),
        false => Err(Errno::EINVAL),
    }
}

/// The files that entry `name` of the directory of `dir` stands for, or
/// `None` if there is no such entry.
pub fn search(shared: &Shared, dir: &Body, name: &[u8]) -> Result<Option<Body>> {
    let follows = shared.config.follows_redirects() || !shared.data.is_empty();
    let mut search = Search {
        shared,
        name: name.to_vec(),
        is_dir: false,
        opaque: false,
        marked: false,
        stop: false,
        last: !follows && dir.lower.is_empty(),
        redirected: false,
        metacopy: false,
        absolute: false,
    };
    let mut upper = None;
    let mut origin = None;
    let mut redirect = None;
    if let Some(upper_dir) = &dir.upper {
        upper = search.layer(upper_dir)?;
        if let Some(upper) = upper.as_ref().filter(|_| !search.is_dir) {
            let mark = shared.mark(upper, Mark::Origin);
            origin = mark.and_then(|mark| Origin::decode(&mark));
        }
        redirect = search.redirected.then(|| search.name.clone());
    }
    let opaque = search.opaque;
    let upper_metacopy = upper.is_some() && !search.is_dir && search.metacopy;

    let from_root = |name: &Vec<u8>| name.starts_with(b"/");
    let mut stack = match redirect.as_ref().is_some_and(from_root) {
        true => shared.tops.clone(),
        false => dir.lower.clone(),
    };
    let mut lower: Vec<Real> = Vec::new();
    let mut at = 0;
    while !search.stop && at < stack.len() {
        let base = stack[at].clone();
        at += 1;
        search.may_follow()?;
        if !follows {
            search.last = at == stack.len();
        } else if search.is_dir || shared.data.is_empty() {
            search.last = base.layer.at == shared.tops.len();
        }
        let Some(found) = search.layer(&base)? else {
            continue;
        };
        if let Some(upper) = upper.as_ref().filter(|_| lower.is_empty()) {
            let moved = |origin: &Origin| shared.origin_of(&found).as_ref() != Some(origin);
            if search.is_dir {
                fix_origin(shared, dir, upper, &found)?;
            } else if shared.index.is_some() && origin.as_ref().is_some_and(moved) {
                return Err(Errno::ESTALE);
            }
        }
        // Of the files without data only the top one counts.
        if !search.metacopy || lower.is_empty() {
            lower.push(found);
        }
        if search.redirected && from_root(&search.name) && !Arc::ptr_eq(&stack, &shared.tops) {
            stack = shared.tops.clone();
            at = base.layer.at;
        }
    }
    let mut lazy = None;
    if search.metacopy && !lower.is_empty() && !shared.data.is_empty() && search.absolute {
        search.metacopy = false;
        lazy = Some(search.name.clone());
    } else {
        search.may_follow()?;
    }
    if search.metacopy || upper_metacopy && lower.is_empty() {
        return Err(Errno::EIO);
    }

    let is_dir = search.is_dir;
    let mut came = None;
    let mut indexed = None;
    let mut whole = !upper_metacopy;
    if !is_dir {
        let below = lower.first().map(|lower| (lower, lower.metadata()));
        if upper.is_none() {
            origin = match (&shared.index, &below) {
                (Some(_), Some((lower, _))) => shared.origin_of(lower),
                _ => None,
            };
        }
        if let (Some(_), Some(origin)) = (&shared.index, &origin) {
            let links = below.as_ref().map(|(_, meta)| meta.nlink);
            let file_type = match (&upper, &below) {
                (Some(upper), _) => Some(upper.metadata().file_type),
                (None, below) => below.as_ref().map(|(_, meta)| meta.file_type),
            };
            if let Some(index) = indexed_as(shared, upper.as_ref(), origin, file_type)? {
                indexed = Some(shared.links(&index, links.unwrap_or(0)));
                if upper.is_none() {
                    redirect = redirect_of(shared, &index)?;
                    whole = shared.mark(&index, Mark::Metacopy).is_none();
                    let follows = shared.config.metacopy || whole;
                    let redirects = shared.config.follows_redirects() || redirect.is_none();
                    if !(follows && redirects) {
                        return Err(Errno::EPERM);
                    }
                    upper = Some(index);
                }
            }
        }
        came = match &below {
            Some((lower, meta)) if upper.is_some() => {
                let stays = indexed.is_some() || meta.nlink == 1;
                stays.then(|| Came::from(lower))
            }
            _ if upper.is_some() => origin.and_then(|origin| shared.find_origin(&origin)),
            _ => None,
        };
    } else if let (Some(_), Some(below)) = (&upper, lower.first()) {
        came = Some(Came::from(below));
    }
    let impure = match &upper {
        Some(upper) if is_dir => shared.mark(upper, Mark::Impure).as_deref() == Some(b"y"),
        _ => false,
    };
    if upper.is_none() && lower.is_empty() {
        return Ok(None);
    }
    Ok(Some(Body {
        upper,
        lower: lower.into(),
        whole,
        lazy,
        came,
        redirect,
        opaque,
        impure,
        marked: search.marked,
        indexed,
        gone: false,
        covered: false,
    }))
}

/// The file of the index for the lower file `origin`, whose copy is `upper`
/// if the name has one.
fn indexed_as(
    shared: &Shared,
    upper: Option<&Real>,
    origin: &Origin,
    file_type: Option<FileType>,
) -> Result<Option<Real>> {
    let Some(index) = &shared.index else {
        return Ok(None);
    };
    let Some(found) = index.child(&origin.index_name(), None)? else {
        return Ok(None);
    };
    let meta = found.metadata();
    // A whiteout says that all names of the file went away.
    if shared.whiteout(&found, &meta) || Some(meta.file_type) != file_type {
        return Err(Errno::EIO);
    }
    let same = upper.is_none_or(|upper| upper.is(&found));
    Ok(same.then_some(found))
}

/// Writes down which directory below `upper`, in `dir`, stands for, if a
/// tool made it without saying so.
fn fix_origin(shared: &Shared, dir: &Body, upper: &Real, lower: &Real) -> Result<()> {
    let unknown = shared.marks && shared.writable().is_ok();
    if !unknown || shared.mark(upper, Mark::Origin).is_some() {
        return Ok(());
    }
    shared.set_origin(upper, shared.origin_of(lower).as_ref())?;
    match &dir.upper {
        Some(parent) if !dir.impure => shared.set_mark(parent, Mark::Impure, b"y", Ok(())),
        _ => Ok(()),
    }
}

/// The file with the data of a file that a redirect, `path`, leads to in the
/// layers with nothing but data.
pub fn search_data(shared: &Shared, path: &[u8]) -> Result<Real> {
    let in_layer = |layer: &Arc<Layer>| -> Result<Option<Real>> {
        let mut at = Real::root(layer);
        for name in path
            .split(|&byte| byte == b'/')
            .filter(|name| !name.is_empty())
        {
            match at.child(name, shared.reader()) {
                Ok(Some(child)) => at = child,
                Ok(None) | Err(Errno::ENOTDIR) => return Ok(None),
                Err(err) => return Err(err),
            }
        }
        let regular = at.metadata().file_type == FileType::Regular;
        Ok(regular.then_some(at))
    };
    for layer in &shared.data {
        if let Ok(Some(found)) = in_layer(layer) {
            return Ok(found);
        }
    }
    Err(Errno::ENOENT)
}

/// `EIO` if the mount demands that the data of `meta` have the digest that
/// its metacopy mark gives: no file here has one that the kernel checked.
pub fn verify(shared: &Shared, meta: &Real) -> Result<()> {
    let has_digest = || {
        let mark = shared.mark(meta, Mark::Metacopy).unwrap_or_default();
        mark.get(DIGEST_HEADER - 1)
            .is_some_and(|&algorithm| algorithm != 0)
    };
    match shared.config.verity {
        Verity::Off => Ok(()),
        Verity::On if !has_digest() => Ok(()),
        Verity::On | Verity::Require => Err(Errno::EIO),
    }
}
