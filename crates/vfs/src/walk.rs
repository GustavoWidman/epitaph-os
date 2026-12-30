//! Path resolution with Linux semantics.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::{Cell, OnceCell};
use core::sync::atomic::Ordering;

use abi::resolve::*;

use crate::names::{self, Goal, Reached, Rest};
use crate::path::{FsContext, Path};
use crate::{
    gate, shared_dirs, Access, Cred, Errno, FileType, MountFlags, Result, Way, MAX_SYMLINKS,
    NAME_MAX, PATH_MAX,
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
    /// reference to it each, as long as that gets them anywhere. Also returns
    /// whether it got as far as the table knows.
    fn set_out<'p>(
        self,
        rest: Rest<'p>,
        walk: &Walk,
        goal: Goal,
        role: Role,
    ) -> Result<(Path, Rest<'p>, bool)> {
        let cred = walk.cred;
        let go = |start: &Path| {
            // Nothing here waits: the context is locked.
            let owners = start.mount.owners().is_some();
            let may_run = names::is_known_to_let(&**start.inode(), cred, owners);
            let (reached, left) = match may_run {
                true => names::run(start, rest, cred, owners, goal)?,
                false => (Reached::Here, rest),
            };
            let dentry = match reached {
                Reached::Here => start.dentry.clone(),
                Reached::Child(dentry) => dentry,
                Reached::Mounted(mount) => return Ok((mount.root_path(), left, true, false)),
            };
            Ok((
                Path {
                    mount: start.mount.clone(),
                    dentry,
                },
                left,
                false,
                may_run,
            ))
        };
        let (path, left, crossed, has_run) = match self {
            Start::Root(fs) => fs.look(|places| go(&places.root))?,
            Start::Cwd(fs) => fs.look(|places| go(&places.cwd))?,
            Start::At(path) => return Ok((path, rest, false)),
        };
        // Resolving a stack of mounts can drop the last hold on one.
        // Do it outside the context lock.
        let path = if crossed {
            walk.crossed(walk.enter(path, walk.visit(role, left))?)?
        } else {
            path
        };
        Ok((path, left, has_run))
    }
}

/// Where a walk along a path ends.
enum End {
    At(Path),
    Before(Parent),
}

impl End {
    /// `ENOTDIR` if it `wants_dir` and `path` is none.
    fn file(path: Path, wants_dir: bool) -> Result<End> {
        match wants_dir && !path.is_dir() {
            true => Err(Errno::ENOTDIR),
            false => {
                gate::pass(&path);
                Ok(End::At(path))
            }
        }
    }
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

/// What a symlink is followed for, or a mount gone into.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// A directory on the way.
    Way,
    /// The file that the whole path names.
    Target,
}

impl Role {
    fn of(is_target: bool) -> Role {
        match is_target {
            true => Role::Target,
            false => Role::Way,
        }
    }
}

/// What a walk does at a mount that has something mounted on it once
/// somebody comes, as [`crate::Automount`] says.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Visit {
    /// Has it mounted, and goes there.
    Ask,
    /// The same, for a name that is made if it is missing: nobody else is to
    /// make it.
    Make,
    /// Goes on to what is mounted, once none comes or goes.
    Look,
    /// Goes on to what is mounted, without waiting: for a name that is about
    /// to change, maybe with locks held.
    Pass,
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
    /// How often it had something mounted, which counts like a link.
    asked: Cell<u32>,
    /// Whether the file that the path names is one to have mounted, as what
    /// is on the way always is.
    asks: bool,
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
            asked: Cell::new(0),
            asks: false,
            unmounting: false,
        }
    }

    /// If `asks`, a mount that waits for a visitor at the end of the path
    /// gets one.
    pub(crate) fn asking(mut self, asks: bool) -> Walk<'a> {
        self.asks = asks;
        self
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

    /// What to do at a mount the walk comes to for `role`, with `rest` left
    /// to go.
    fn visit(&self, role: Role, rest: Rest) -> Visit {
        match self.asks || role == Role::Way || !rest.is_empty() {
            true => Visit::Ask,
            false => Visit::Look,
        }
    }

    /// The location after descending through every mount stacked on `path`,
    /// as [`cover`] does, and what each has mounted for a visitor. Unless
    /// it is to `Pass`, the walk holds no lock.
    #[inline]
    fn enter(&self, path: Path, visit: Visit) -> Result<Path> {
        match path.dentry.may_be_mountpoint() {
            true => self.descend(path, visit)?.ok_or(Errno::ENOENT),
            false => Ok(path),
        }
    }

    /// The same where there may be a mount. `None` if the name of a place is
    /// to be looked up again.
    #[inline(never)]
    fn descend(&self, mut path: Path, visit: Visit) -> Result<Option<Path>> {
        loop {
            let way = match visit {
                Visit::Pass => Way::On,
                _ => self.arrive(&path, visit)?,
            };
            if way == Way::Back {
                self.count_question()?;
                return Ok(None);
            }
            path = match path.covering() {
                Some(mount) => mount.root_path(),
                None if way == Way::On => return Ok(Some(path)),
                None => {
                    self.count_question()?;
                    continue;
                }
            };
        }
    }

    /// Which way the walk goes from `path`, where something may be mounted
    /// for it.
    fn arrive(&self, path: &Path, visit: Visit) -> Result<Way> {
        let automount = path.mount.fs.automount();
        match automount.filter(|_| path.inode().awaits_visitors()) {
            Some(automount) if self.rules & RESOLVE_NO_XDEV != 0 => {
                let goes_on = automount.is_on_the_way(path);
                goes_on.then_some(Way::On).ok_or(Errno::EXDEV)
            }
            Some(automount) => automount.arrive(path, visit != Visit::Look),
            None => Ok(Way::On),
        }
    }

    /// Has entry `name` of `dir` made where the filesystem does that for who
    /// comes. `ENOENT` where it does not.
    #[cold]
    fn miss(&self, dir: &Path, name: &[u8]) -> Result<()> {
        let automount = dir.mount.fs.automount();
        match automount.filter(|automount| automount.makes_names(dir)) {
            Some(_) if self.rules & RESOLVE_NO_XDEV != 0 => return Err(Errno::EXDEV),
            Some(automount) => automount.miss(dir, name)?,
            None => return Err(Errno::ENOENT),
        }
        self.count_question()
    }

    /// The walk had something mounted.
    fn count_question(&self) -> Result<()> {
        self.asked.set(self.asked.get() + 1);
        self.check_links()
    }

    fn check_links(&self) -> Result<()> {
        match self.links + self.asked.get() > MAX_SYMLINKS {
            true => Err(Errno::ELOOP),
            false => Ok(()),
        }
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
            End::Before(_) => unreachable!("the walk takes the last component too"),
        }
    }

    /// Resolves every component of `path` but the last.
    pub(crate) fn parent(&mut self, start: Start<'a>, path: &[u8]) -> Result<Parent> {
        match self.go(start, path, Goal::Parent)? {
            End::Before(parent) => Ok(parent),
            End::At(_) => unreachable!("the last component is left"),
        }
    }

    /// Goes along `path` from `start` to the file it names, or to its last
    /// component if that is the `goal`.
    ///
    /// A symlink sends the walk along its target first, and then on along
    /// what is left of `path`, if anything. The targets it is along wait on
    /// the heap, as on Linux's stack of links, not each in a frame of a call
    /// of its own: the walk takes as much of the kernel stack through all the
    /// links it may follow as through none.
    fn go(&mut self, start: Start<'a>, path: &[u8], goal: Goal) -> Result<End> {
        // The path, or the target of its last link, ended in `/`.
        let mut wants_dir = path.ends_with(b"/");
        let role = Role::of(!wants_dir);
        let (mut dir, mut at, mut has_run) = self.set_out(start, path, goal, role)?;
        // The target the walk is along, and those that led to it and that it
        // has not come to the end of, the innermost last.
        let mut detour: Option<Detour> = None;
        let mut outer: Vec<Detour> = Vec::new();
        let last = loop {
            // The end of a detour is still on the way to the wanted file,
            // unless the last link of the path led there.
            let leads_there = detour.is_none() || outer.is_empty() && at == path.len();
            let role = Role::of(leads_there && !wants_dir);
            let (text, gone, here) = match &mut detour {
                Some(Detour { target, at }) => (&target[..], at, Goal::Follow),
                None => (path, &mut at, goal),
            };
            let mut rest = Rest::new(&text[*gone..]);
            if !core::mem::take(&mut has_run) {
                rest = self.run(&mut dir, rest, here, role)?;
            }
            let Some((name, after)) = rest.split() else {
                if detour.is_some() {
                    detour = outer.pop();
                    continue;
                }
                if goal == Goal::Parent {
                    break Last::Root;
                }
                return End::file(dir, wants_dir);
            };
            if name.len() > NAME_MAX {
                return Err(Errno::ENAMETOOLONG);
            }
            if here == Goal::Parent && after.is_empty() {
                break match name {
                    b"." => Last::Dot,
                    b".." => Last::DotDot,
                    name => Last::Name(name.to_vec()),
                };
            }
            *gone = text.len() - after.len();
            gate::pass(&dir);
            let child = self.step(&dir, name, self.visit(role, after))?;
            // After the last name of a target the walk goes on along what
            // led to the link.
            if after.is_empty() {
                detour = outer.pop();
            }
            let is_last = detour.is_none() && at == path.len();
            let follows = !is_last || goal == Goal::Follow || wants_dir;
            if child.file_type() != FileType::Symlink || !follows {
                if is_last {
                    return End::file(child, wants_dir);
                }
                if !child.is_dir() {
                    return Err(Errno::ENOTDIR);
                }
                dir = child;
                continue;
            }
            match self.link(&dir, &child, Role::of(is_last))? {
                Link::Magic(target) if is_last => return End::file(target, wants_dir),
                Link::Magic(target) if !target.is_dir() => return Err(Errno::ENOTDIR),
                Link::Magic(target) => dir = target,
                Link::Text(target) => {
                    wants_dir |= is_last && target.ends_with(b"/");
                    let role = Role::of(is_last && !wants_dir);
                    let at;
                    (dir, at, has_run) =
                        self.set_out(Start::At(dir), &target, Goal::Follow, role)?;
                    outer.extend(detour.replace(Detour { target, at }));
                }
            }
        };
        gate::pass(&dir);
        Ok(End::Before(Parent {
            dir,
            last,
            trailing_slash: wants_dir,
        }))
    }

    /// Where a walk along `text` from `start` begins, which may be the root,
    /// and how far along `text` the table of names takes it from there. Also
    /// whether the table knows no more of it.
    fn set_out(
        &self,
        start: Start<'a>,
        text: &[u8],
        goal: Goal,
        role: Role,
    ) -> Result<(Path, usize, bool)> {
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
        let (dir, rest, has_run) = start.set_out(Rest::new(text), self, goal, role)?;
        dir.check_lookup()?;
        Ok((dir, text.len() - rest.len(), has_run))
    }

    /// Takes `dir` as far along `rest` as the table of names knows the way,
    /// checking each mount it crosses. Returns what is left to go.
    fn run<'p>(
        &self,
        dir: &mut Path,
        mut rest: Rest<'p>,
        goal: Goal,
        role: Role,
    ) -> Result<Rest<'p>> {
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
                Reached::Mounted(mount) => {
                    let inside = self.enter(mount.root_path(), self.visit(role, rest))?;
                    *dir = self.crossed(inside)?;
                }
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
        self.check_links()?;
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
    pub(crate) fn step(&self, dir: &Path, component: &[u8], visit: Visit) -> Result<Path> {
        if !dir.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        self.search(dir)?;
        match component {
            b"." => Ok(dir.clone()),
            b".." => self.up(dir, visit),
            name => loop {
                let found = names::lookup(&dir.dentry, name, || dir.dentry.lookup(name));
                let dentry = match found {
                    Err(Errno::ENOENT) if matches!(visit, Visit::Ask | Visit::Look) => {
                        self.miss(dir, name)?;
                        continue;
                    }
                    found => found?,
                };
                let child = Path {
                    mount: dir.mount.clone(),
                    dentry,
                };
                if !child.dentry.may_be_mountpoint() {
                    return Ok(child);
                }
                if let Some(child) = self.descend(child, visit)? {
                    return self.cross(dir, child);
                }
            },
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
        let child = Path {
            mount: dir.mount.clone(),
            dentry,
        };
        self.cross(dir, self.enter(child, Visit::Pass)?)
    }

    fn up(&self, from: &Path, visit: Visit) -> Result<Path> {
        if self.rules & RESOLVE_BENEATH != 0 && from.same(self.root()) {
            return Err(Errno::EXDEV);
        }
        let above = self.above(from, visit)?;
        // A directory that a rename moved out of the root on the way leads
        // up past it.
        if self.is_scoped() && !above.is_under(self.root()) {
            return Err(Errno::EAGAIN);
        }
        self.cross(from, above)
    }

    /// The directory above `from`, or itself if it is a root. `ENOENT`
    /// outside of what a mount shows, as `Mount::directory_above` says.
    fn above(&self, from: &Path, visit: Visit) -> Result<Path> {
        let mut at = from.clone();
        loop {
            if at.same(self.root()) {
                return Ok(at);
            }
            if !at.is_mount_root() {
                let dentry = at.mount.directory_above(&at.dentry)?;
                let above = Path {
                    mount: at.mount,
                    dentry,
                };
                return self.enter(above, visit);
            }
            match at.mount.mountpoint() {
                Some(mountpoint) => at = mountpoint,
                None => return Ok(at),
            }
        }
    }
}
