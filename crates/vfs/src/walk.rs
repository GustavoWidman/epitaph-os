//! Path resolution with Linux semantics.

use alloc::vec::Vec;

use crate::mount::cover;
use crate::path::Path;
use crate::{Access, Cred, Errno, FileType, MountFlags, Result, MAX_SYMLINKS, NAME_MAX, PATH_MAX};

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

/// One resolution: its process root, its credentials, and the symlinks it
/// has followed so far.
pub(crate) struct Walk<'a> {
    cred: &'a Cred,
    root: Path,
    links: u32,
}

impl<'a> Walk<'a> {
    pub(crate) fn new(cred: &'a Cred, root: Path) -> Walk<'a> {
        Walk {
            cred,
            root,
            links: 0,
        }
    }

    /// Resolves `path` from `start`, following a final symlink when `follow`
    /// is set or the path ends in `/`.
    pub(crate) fn resolve(&mut self, start: Path, path: &[u8], follow: bool) -> Result<Path> {
        let parent = self.parent(start, path)?;
        self.finish(parent, follow)
    }

    /// Resolves every component of `path` but the last.
    pub(crate) fn parent(&mut self, start: Path, path: &[u8]) -> Result<Parent> {
        if path.len() >= PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        let mut dir = if path[0] == b'/' {
            self.root.clone()
        } else {
            start
        };
        let trailing_slash = path.ends_with(b"/");
        let mut components = path.split(|&byte| byte == b'/').filter(|c| !c.is_empty());
        let Some(mut component) = components.next() else {
            return Ok(Parent {
                dir,
                last: Last::Root,
                trailing_slash,
            });
        };
        for next in components {
            dir = self.enter(&dir, component)?;
            component = next;
        }
        let last = match component {
            b"." => Last::Dot,
            b".." => Last::DotDot,
            name if name.len() > NAME_MAX => return Err(Errno::ENAMETOOLONG),
            name => Last::Name(name.to_vec()),
        };
        Ok(Parent {
            dir,
            last,
            trailing_slash,
        })
    }

    /// Steps to the last component of `parent`, following symlinks as
    /// [`Walk::resolve`] does.
    pub(crate) fn finish(&mut self, mut parent: Parent, follow: bool) -> Result<Path> {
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
                parent = self.follow(&parent.dir, &child)?;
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
    pub(crate) fn follow(&mut self, dir: &Path, link: &Path) -> Result<Parent> {
        self.links += 1;
        if self.links > MAX_SYMLINKS || link.mount_flags().contains(MountFlags::NOSYMFOLLOW) {
            return Err(Errno::ELOOP);
        }
        if let Some(target) = link.inode().target()? {
            return Ok(Parent {
                dir: target,
                last: Last::Here,
                trailing_slash: false,
            });
        }
        let target = link.inode().readlink()?;
        self.parent(dir.clone(), &target)
    }

    /// Steps through an intermediate component, which must end up a directory.
    fn enter(&mut self, dir: &Path, component: &[u8]) -> Result<Path> {
        if component.len() > NAME_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        let mut child = self.step(dir, component)?;
        if child.file_type() == FileType::Symlink {
            let parent = self.follow(dir, &child)?;
            child = self.finish(parent, true)?;
        }
        if !child.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        Ok(child)
    }

    /// Looks up one component in `dir` without following a symlink: `.`,
    /// `..` (which stops at the process root and climbs out of mounts), or a
    /// name (which descends into whatever is mounted on it).
    pub(crate) fn step(&self, dir: &Path, component: &[u8]) -> Result<Path> {
        if !dir.is_dir() {
            return Err(Errno::ENOTDIR);
        }
        dir.access(self.cred, Access::EXEC)?;
        match component {
            b"." => Ok(dir.clone()),
            b".." => Ok(self.up(dir)),
            name => {
                let dentry = dir.dentry.lookup(name)?;
                if dir.mount.fs.keeps_dentries() {
                    crate::dentry::keep(&dentry);
                }
                Ok(cover(Path {
                    mount: dir.mount.clone(),
                    dentry,
                }))
            }
        }
    }

    fn up(&self, from: &Path) -> Path {
        let mut at = from.clone();
        loop {
            if at.same(&self.root) {
                return at;
            }
            if at.is_mount_root() {
                match at.mount.mountpoint() {
                    Some(mountpoint) => {
                        at = mountpoint;
                        continue;
                    }
                    None => return at,
                }
            }
            return match at.dentry.parent() {
                Some(dentry) => cover(Path {
                    mount: at.mount,
                    dentry,
                }),
                // Moved out of the part a bind mount shows, up to the root
                // of the filesystem.
                None => at,
            };
        }
    }
}
