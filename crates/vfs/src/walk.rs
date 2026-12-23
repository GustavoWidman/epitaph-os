//! Path resolution with Linux semantics.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::OnceCell;
use core::sync::atomic::Ordering;

use abi::resolve::*;

use crate::mount::cover;
use crate::names::{self, Goal, Reached, Rest};
use crate::path::{FsContext, Path};
use crate::{
    shared_dirs, Access, Cred, Errno, FileType, MountFlags, Result, MAX_SYMLINKS, NAME_MAX,
    PATH_MAX,
};

/// The last component of a path, which each call treats its own way.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Last {
    Name(Vec<u8>),
    Dot,
    DotDot,
    /// The path names the root itself, as `/` does.
    Root,
    /// A link went straight to the file, which is the `dir` of the
    /// [`Parent`] though it may be no directory.
    Here,
}

impl Last {
    fn as_component(&self) -> &[u8] {
        match self {
            Last::Name(name) => name,
            Last::Dot | Last::Root | Last::Here => b".",
            Last::DotDot => b"..",
        }
    }
}

/// A resolved parent directory and the last component under it.
pub(crate) struct Parent {
    pub(crate) dir: Path,
    pub(crate) last: Last,
    /// The path ended in `/`, which demands a directory.
    pub(crate) trailing_slash: bool,
}

/// Where a walk begins.
pub(crate) enum Start<'a> {
    /// At the root of the context.
    Root(&'a FsContext),
    /// At its working directory.
    Cwd(&'a FsContext),
    At(Path),
}

impl Start<'_> {
    pub(crate) fn path(self) -> Path {
        match self {
            Start::Root(fs) => fs.root(),
            Start::Cwd(fs) => fs.cwd(),
            Start::At(path) => path,
        }
    }

    /// Goes along `rest` from here, as far as the table of names knows the
    /// way. Threads that walk from the directory they share do not count a
    /// reference to it each, as long as that gets them anywhere.
    fn set_out<'p>(self, rest: Rest<'p>, walk: &Walk, goal: Goal) -> Result<(Path, Rest<'p>)> {
        let cred = walk.cred;
        let go = |start: &Path| {
            // Nothing here waits: the context is locked.
            let owners = start.mount.owners().is_some();
            let (reached, left) = match names::is_known_to_let(&**start.inode(), cred, owners) {
                true => names::run(start, rest, cred, owners, goal)?,
                false => (Reached::Here, rest),
            };
            let dentry = match reached {
                Reached::Here => start.dentry.clone(),
                Reached::Child(dentry) => dentry,
                Reached::Mounted(mount) => return Ok((mount.root_path(), left, true)),
            };
            Ok((
                Path {
                    mount: start.mount.clone(),
                    dentry,
                },
                left,
                false,
            ))
        };
        let (path, left, crossed) = match self {
            Start::Root(fs) => fs.look(|places| go(&places.root))?,
            Start::Cwd(fs) => fs.look(|places| go(&places.cwd))?,
            Start::At(path) => return Ok((path, rest)),
        };
        // Resolving a stack of mounts can drop the last hold on one.
        // Do it outside the context lock.
        let path = if crossed {
            walk.crossed(cover(path))?
        } else {
            path
        };
        Ok((path, left))
    }
}

/// Where a walk along a path ends.
enum End {
    At(Path),
    Before(Parent),
}

/// What a symlink leads to.
enum Link {
    /// The file itself, as a link of procfs gives it.
    Magic(Path),
    /// Its target, a path from the directory the link is in.
    Text(Vec<u8>),
}

/// The target of a symlink on the way, which a walk goes along before it
/// goes on along what led to the link.
struct Detour {
    target: Vec<u8>,
    /// How far along it the walk is.
    at: usize,
}

/// What a symlink is followed for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// A directory on the way.
    Way,
    /// The file that the whole path names.
    Target,
}

/// One resolution: its process root, its credentials, the `RESOLVE_*` rules
/// it keeps to, and the symlinks it has followed so far.
pub(crate) struct Walk<'a> {
    cred: &'a Cred,
    fs: &'a FsContext,
    /// The process root, from when it is first needed.
    root: OnceCell<Path>,
    rules: u64,
    links: u32,
    unmounting: bool,
}

impl<'a> Walk<'a> {
    pub(crate) fn new(cred: &'a Cred, fs: &'a FsContext) -> Walk<'a> {
        Walk {
            cred,
            fs,
            root: OnceCell::new(),
            rules: 0,
            links: 0,
            unmounting: false,
        }
    }

    /// A walk that keeps to `rules`, and for which `start` is the root if
    /// they do not let it out of there.
    pub(crate) fn within(mut self, start: &Path, rules: u64) -> Walk<'a> {
        self.rules = rules;
        if self.is_scoped() {
            self.root = OnceCell::from(start.clone());
        }
        self
    }

    /// Looking up the target of umount does not clear its expiry mark.
    pub(crate) fn unmounting(mut self) -> Self {
        self.unmounting = true;
        self
    }

    fn root(&self) -> &Path {
        self.root.get_or_init(|| self.fs.root())
    }

    fn is_scoped(&self) -> bool {
        self.rules & (RESOLVE_BENEATH | RESOLVE_IN_ROOT) != 0
    }

    /// Goes from a directory on `from` to one on `to`, which the rules may
    /// forbid.
    fn cross(&self, from: &Path, to: Path) -> Result<Path> {
        if Arc::ptr_eq(&from.mount, &to.mount) {
            return Ok(to);
        }
        self.crossed(to)
    }

    /// The walk came to `to` from a different mount.
    fn crossed(&self, to: Path) -> Result<Path> {
        if self.rules & RESOLVE_NO_XDEV != 0 {
            return Err(Errno::EXDEV);
        }
        // Every CPU comes by here, so the mark is written only to change it.
        let expiring = &to.mount.expiring;
        if !self.unmounting && expiring.load(Ordering::Relaxed) {
            expiring.store(false, Ordering::Relaxed);
        }
        Ok(to)
    }

    /// Where a path that starts with `/` starts, when it is the target of a
    /// link in `from`, or what the caller asked for, with the root in `from`.
    fn jump_to_root(&self, from: Start<'a>) -> Result<Start<'a>> {
        if self.rules & RESOLVE_BENEATH != 0 {
            return Err(Errno::EXDEV);
        }
        match from {
            Start::At(_) if self.links != 0 && self.rules == 0 => Ok(Start::Root(self.fs)),
            Start::At(from) if self.links != 0 => {
                let root = self.cross(&from, self.root().clone())?;
                Ok(Start::At(root))
            }
            start => Ok(start),
        }
    }

    /// Resolves `path` from `start`, following a final symlink when `follow`
    /// is set or the path ends in `/`.
    pub(crate) fn resolve(&mut self, start: Start<'a>, path: &[u8], follow: bool) -> Result<Path> {
        let goal = if follow { Goal::Follow } else { Goal::NoFollow };
        match self.go(start, path, goal)? {
            End::At(path) => Ok(path),
            End::Before(parent) => self.finish(parent, follow, Role::Target),
        }
    }

    /// Resolves every component of `path` but the last.
    pub(crate) fn parent(&mut self, start: Start<'a>, path: &[u8]) -> Result<Parent> {
        match self.go(start, path, Goal::Parent)? {
            End::Before(parent) => Ok(parent),
            End::At(_) => unreachable!("the last component is left"),
        }
    }

    /// Goes along `path` from `start` to its last component, or to the file
    /// it names if the table of names knows that and `goal` does not ask
    /// for what it is in.
    ///
    /// A symlink on the way sends the walk along its target first, and then
    /// on along `path`. The targets it is along wait on the heap, as on
    /// Linux's stack of links, not each in a frame of a call of its own: the
    /// walk takes as much of the kernel stack through all the links it may
    /// follow as through none.
    fn go(&mut self, start: Start<'a>, path: &[u8], goal: Goal) -> Result<End> {
        let trailing_slash = path.ends_with(b"/");
        let (mut dir, mut at) = self.set_out(start, path, goal)?;
        // The targets of the links on the way that the walk has not come to
        // the end of, the innermost last.
        let mut detours: Vec<Detour> = Vec::new();
        let last = loop {
            let outermost = detours.is_empty();
            let (text, gone) = match detours.last_mut() {
                Some(Detour { target, at }) => (&target[..], at),
                None => (path, &mut at),
            };
            // The end of a detour is still on the way to the wanted file.
            let here = if outermost { goal } else { Goal::Follow };
            let rest = self.run(&mut dir, Rest::new(&text[*gone..]), here)?;
            let Some((name, after)) = rest.split() else {
                if detours.pop().is_some() {
                    continue;
                }
                if goal == Goal::Parent {
                    break Last::Root;
                }
                return Ok(End::At(dir));
            };
            if outermost && after.is_empty() {
                break match name {
                    b"." => Last::Dot,
                    b".." => Last::DotDot,
                    name if name.len() > NAME_MAX => return Err(Errno::ENAMETOOLONG),
                    name => Last::Name(name.to_vec()),
                };
            }
            *gone = text.len() - after.len();
            let is_end_of_target = after.is_empty();
            if name.len() > NAME_MAX {
                return Err(Errno::ENAMETOOLONG);
            }
            let child = self.step(&dir, name)?;
            // After the last name of a target the walk goes on along what
            // led to the link.
            if is_end_of_target {
                detours.pop();
            }
            if child.file_type() != FileType::Symlink {
                if !child.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                dir = child;
                continue;
            }
            match self.link(&dir, &child, Role::Way)? {
                Link::Magic(target) if !target.is_dir() => return Err(Errno::ENOTDIR),
                Link::Magic(target) => dir = target,
                Link::Text(target) => {
                    let (from, gone) = self.set_out(Start::At(dir), &target, Goal::Follow)?;
                    dir = from;
                    detours.push(Detour { target, at: gone });
                }
            }
        };
        Ok(End::Before(Parent {
            dir,
            last,
            trailing_slash,
        }))
    }

    /// Where a walk along `text` from `start` begins, which may be the root,
    /// and how far along `text` the table of names takes it from there.
    fn set_out(&self, start: Start<'a>, text: &[u8], goal: Goal) -> Result<(Path, usize)> {
        if text.len() >= PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        if text.is_empty() {
            return Err(Errno::ENOENT);
        }
        let start = if text[0] == b'/' {
            self.jump_to_root(start)?
        } else {
            start
        };
        let (dir, rest) = start.set_out(Rest::new(text), self, goal)?;
        dir.check_lookup()?;
        Ok((dir, text.len() - rest.len()))
    }

    /// Takes `dir` as far along `rest` as the table of names knows the way,
    /// checking each mount it crosses. Returns what is left to go.
    fn run<'p>(&self, dir: &mut Path, mut rest: Rest<'p>, goal: Goal) -> Result<Rest<'p>> {
        // What says no says it again on the slow way.
        while !rest.is_empty() && dir.inode().known().is_some() && self.search(dir).is_ok() {
            let owners = dir.mount.owners().is_some();
            let (reached, left) = names::run(dir, rest, self.cred, owners, goal)?;
            rest = left;
            match reached {
                Reached::Here => break,
                Reached::Child(dentry) => {
                    dir.dentry = dentry;
                    break;
                }
                Reached::Mounted(mount) => *dir = self.crossed(cover(mount.root_path()))?,
            }
        }
        Ok(rest)
    }

    /// `EACCES` unless `dir` may be searched.
    fn search(&self, dir: &Path) -> Result<()> {
        let owners = dir.mount.owners().is_some();
        match names::may_search(&**dir.inode(), self.cred, owners) {
            true => Ok(()),
            false => dir.access(self.cred, Access::EXEC),
        }
    }

    /// Steps to the last component of `parent`, following symlinks as
    /// [`Walk::resolve`] does.
    fn finish(&mut self, mut parent: Parent, follow: bool, role: Role) -> Result<Path> {
        loop {
            if parent.last == Last::Here {
                if parent.trailing_slash && !parent.dir.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                return Ok(parent.dir);
            }
            let child = self.step(&parent.dir, parent.last.as_component())?;
            let file_type = child.file_type();
            if file_type == FileType::Symlink && (follow || parent.trailing_slash) {
                let trailing_slash = parent.trailing_slash;
                parent = self.follow(&parent.dir, &child, role)?;
                parent.trailing_slash |= trailing_slash;
                continue;
            }
            if parent.trailing_slash && file_type != FileType::Directory {
                return Err(Errno::ENOTDIR);
            }
            return Ok(child);
        }
    }

    /// The parent and last component of the target of `link`, which sits in
    /// `dir`.
    pub(crate) fn follow(&mut self, dir: &Path, link: &Path, role: Role) -> Result<Parent> {
        match self.link(dir, link, role)? {
            Link::Magic(target) => Ok(Parent {
                dir: target,
                last: Last::Here,
                trailing_slash: false,
            }),
            Link::Text(target) => self.parent(Start::At(dir.clone()), &target),
        }
    }

    /// Counts `link`, which sits in `dir`, as followed and gives what it
    /// leads to, if the rules let the walk follow it.
    fn link(&mut self, dir: &Path, link: &Path, role: Role) -> Result<Link> {
        self.links += 1;
        if self.links > MAX_SYMLINKS {
            return Err(Errno::ELOOP);
        }
        if role == Role::Target {
            shared_dirs::may_follow(self.cred, dir, link)?;
        }
        if self.rules & RESOLVE_NO_SYMLINKS != 0
            || link.mount_flags().contains(MountFlags::NOSYMFOLLOW)
        {
            return Err(Errno::ELOOP);
        }
        if let Some(target) = link.inode().target()? {
            if self.rules & RESOLVE_NO_MAGICLINKS != 0 {
                return Err(Errno::ELOOP);
            }
            if self.is_scoped() {
                return Err(Errno::EXDEV);
            }
            target.check_lookup()?;
            return Ok(Link::Magic(self.cross(dir, target)?));
        }
        let text = link.inode().readlink()?;
        link.accessed();
        Ok(Link::Text(text))
    }

    /// Looks up one component in `dir` without following a symlink: `.`,
    /// `..` (which stops at the process root and climbs out of mounts), or a
    /// name (which descends into whatever is mounted on it).
    pub(crate) fn step(&self, dir: &Path, component: &[u8]) -> Result<Path> {
        if !dir.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        self.search(dir)?;
        match component {
            b"." => Ok(dir.clone()),
            b".." => self.up(dir),
            name => {
                let dentry = names::lookup(&dir.dentry, name, || dir.dentry.lookup(name))?;
                let child = cover(Path {
                    mount: dir.mount.clone(),
                    dentry,
                });
                self.cross(dir, child)
            }
        }
    }

    /// What entry `name` of `dir` is, or was a moment ago, for who readies it
    /// before the turn to change it: waits for nobody who changes `dir`.
    pub(crate) fn glance(&self, dir: &Path, name: &[u8]) -> Result<Path> {
        if !dir.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        self.search(dir)?;
        let at_once = || dir.dentry.lookup_at_once(name)?.ok_or(Errno::EAGAIN);
        let dentry = match names::lookup(&dir.dentry, name, at_once) {
            Err(Errno::EAGAIN) => dir.dentry.glance(name)?,
            found => found?,
        };
        let child = cover(Path {
            mount: dir.mount.clone(),
            dentry,
        });
        self.cross(dir, child)
    }

    fn up(&self, from: &Path) -> Result<Path> {
        if self.rules & RESOLVE_BENEATH != 0 && from.same(self.root()) {
            return Err(Errno::EXDEV);
        }
        let above = self.above(from)?;
        // A directory that a rename moved out of the root on the way leads
        // up past it.
        if self.is_scoped() && !above.is_under(self.root()) {
            return Err(Errno::EAGAIN);
        }
        self.cross(from, above)
    }

    /// The directory above `from`, or itself if it is a root. `ENOENT`
    /// outside of what a mount shows, as `Mount::directory_above` says.
    fn above(&self, from: &Path) -> Result<Path> {
        let mut at = from.clone();
        loop {
            if at.same(self.root()) {
                return Ok(at);
            }
            if !at.is_mount_root() {
                let dentry = at.mount.directory_above(&at.dentry)?;
                return Ok(cover(Path {
                    mount: at.mount,
                    dentry,
                }));
            }
            match at.mount.mountpoint() {
                Some(mountpoint) => at = mountpoint,
                None => return Ok(at),
            }
        }
    }
}
