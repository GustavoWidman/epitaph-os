//! Files held by a descriptor, for what is done as root in directories of
//! other users: they can put a link in the place of a file between two looks
//! at it, but not change what a descriptor leads to.

use std::ffi::{CString, OsString};
use std::fs::{self, DirBuilder, File, Metadata};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use crate::sys;

/// The most links followed on the way to a file.
const LINKS_MAX: usize = 32;

/// A file, or a link itself, whatever its name leads to by now.
pub struct Held(File);

impl From<File> for Held {
    fn from(file: File) -> Self {
        Self(file)
    }
}

impl Held {
    /// Change the held inode, including a symlink itself, without a second lookup.
    pub fn chown(&self, user: Option<u32>, group: Option<u32>) -> io::Result<()> {
        // SAFETY: the empty path selects the open descriptor.
        sys::check(unsafe {
            libc::fchownat(
                self.0.as_raw_fd(),
                c"".as_ptr(),
                user.unwrap_or(u32::MAX),
                group.unwrap_or(u32::MAX),
                libc::AT_EMPTY_PATH | libc::AT_SYMLINK_NOFOLLOW,
            )
        })
        .map(drop)
    }

    /// Holds what is at `path`. A link there is not followed.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Held> {
        // musl counts `O_PATH` to the access mode, which the standard library
        // lets nobody set.
        const FLAGS: libc::c_int = libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC;
        let path = CString::new(path.as_ref().as_os_str().as_bytes())?;
        // SAFETY: `path` outlives the call.
        let fd = sys::owned(unsafe { libc::open(path.as_ptr(), FLAGS) })?;
        Ok(Held(File::from(fd)))
    }

    /// A path to the file that nobody can change.
    pub fn path(&self) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.0.as_raw_fd()))
    }

    pub fn metadata(&self) -> io::Result<Metadata> {
        self.0.metadata()
    }

    /// The mount the file is in.
    pub fn mount(&self) -> Option<u64> {
        sys::mount_id(&sys::c_string(&self.path().to_string_lossy()))
    }

    /// The paths of what is in the directory.
    pub fn entries(&self) -> io::Result<Vec<PathBuf>> {
        let here = self.path();
        let names = self.names()?;
        Ok(names.into_iter().map(|name| here.join(name)).collect())
    }

    fn names(&self) -> io::Result<Vec<OsString>> {
        let entries = fs::read_dir(self.path())?;
        entries.map(|entry| Ok(entry?.file_name())).collect()
    }

    /// Gives the directory and all in it to a user, following no link. The
    /// directory comes last: once it has the owner, all in it has, even if
    /// this was cut short before.
    pub fn give(&self, uid: u32, gid: u32) -> io::Result<()> {
        Held(self.0.try_clone()?).each_below(|file| file.chown(Some(uid), Some(gid)))?;
        self.chown(Some(uid), Some(gid))
    }

    /// Does something about each file below the directory.
    pub fn each_below(self, act: impl FnMut(&Held) -> io::Result<()>) -> io::Result<()> {
        struct Each<A>(A);
        impl<A: FnMut(&Held) -> io::Result<()>> Visitor for Each<A> {
            fn meet(&mut self, file: &Held, _: &Step) -> io::Result<bool> {
                (self.0)(file).map(|()| true)
            }
        }
        walk(self, PathBuf::new(), &mut Each(act))
    }
}

/// Where a [`walk`] is.
pub struct Step<'a> {
    /// A path to the file by way of the directory it is in, which is held.
    pub path: &'a Path,
    /// The name it goes by: that of the top, and the names from there.
    pub name: &'a Path,
    /// How many directories below the top it is, from one on.
    pub depth: usize,
    /// What it was like when the walk came to it.
    pub found: &'a Metadata,
}

pub trait Visitor {
    /// Comes to a file. Says whether to go into it, if it is a directory.
    /// The walk goes into it after an error too.
    fn meet(&mut self, file: &Held, step: &Step) -> io::Result<bool>;

    /// Leaves a directory that it went into.
    fn leave(&mut self, _: &Step) -> io::Result<()> {
        Ok(())
    }
}

/// Puts `next` with the outcome of what was done before. The first error
/// stays. A file that somebody else removed meanwhile is none.
pub fn gather(outcome: &mut io::Result<()>, next: io::Result<()>) {
    match next {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        next if outcome.is_ok() => *outcome = next,
        _ => {}
    }
}

/// A directory that a [`walk`] is in.
struct Level {
    names: std::vec::IntoIter<OsString>,
    found: Metadata,
    /// The directory itself, while the walk is below it and not too deep.
    held: Option<Held>,
}

impl Level {
    fn new(directory: &Held, found: Metadata) -> io::Result<Level> {
        Ok(Level {
            names: directory.names()?.into_iter(),
            found,
            held: None,
        })
    }

    fn is(&self, found: &Metadata) -> bool {
        (self.found.dev(), self.found.ino()) == (found.dev(), found.ino())
    }
}

/// Goes through all that is below the directory `top`, which goes by the name
/// of `name`, and follows no link. What fails does not keep the walk from the
/// rest: its outcome is the first error.
///
/// Users make the trees it goes through and change them on the way. It holds
/// so many directories and no more however deep a tree is. From below those it
/// goes back up through `..`. If a directory was moved meanwhile, it goes on
/// at the last one it held.
pub fn walk(top: Held, mut name: PathBuf, visitor: &mut impl Visitor) -> io::Result<()> {
    const HELD_MAX: usize = 32;
    let mut outcome = Ok(());
    let found = top.metadata()?;
    let mut levels = vec![Level::new(&top, found)?];
    let mut here = top;
    loop {
        let depth = levels.len();
        let Some(level) = levels.last_mut() else {
            break;
        };
        if let Some(next) = level.names.next() {
            let path = here.path().join(&next);
            let (file, found) = match Held::open(&path).and_then(|it| Ok((it.metadata()?, it))) {
                Ok((found, file)) => (file, found),
                Err(error) => {
                    gather(&mut outcome, Err(error));
                    continue;
                }
            };
            name.push(&next);
            let step = Step {
                path: &path,
                name: &name,
                depth,
                found: &found,
            };
            let enter = visitor.meet(&file, &step).unwrap_or_else(|error| {
                gather(&mut outcome, Err(error));
                true
            });
            if enter && found.is_dir() {
                match Level::new(&file, found) {
                    Ok(below) => {
                        let above = std::mem::replace(&mut here, file);
                        level.held = (depth <= HELD_MAX).then_some(above);
                        levels.push(below);
                        continue;
                    }
                    Err(error) => gather(&mut outcome, Err(error)),
                }
            }
            name.pop();
            continue;
        }
        let Some(done) = levels.pop() else { break };
        let Some(above) = levels.last_mut() else {
            break;
        };
        let up = match above.held.take() {
            Some(held) => Ok(held),
            None => {
                Held::open(here.path().join("..")).and_then(|up| match above.is(&up.metadata()?) {
                    true => Ok(up),
                    false => Err(refused("a directory was moved")),
                })
            }
        };
        match up {
            Ok(up) => {
                here = up;
                let last = name.file_name().unwrap_or_default();
                let path = here.path().join(last);
                let step = Step {
                    path: &path,
                    name: &name,
                    depth: levels.len(),
                    found: &done.found,
                };
                gather(&mut outcome, visitor.leave(&step));
                name.pop();
            }
            Err(error) => {
                gather(&mut outcome, Err(error));
                name.pop();
                while let Some(level) = levels.last_mut() {
                    if let Some(held) = level.held.take() {
                        here = held;
                        break;
                    }
                    levels.pop();
                    name.pop();
                }
            }
        }
    }
    outcome
}

/// Where a file is or is to be, inside a directory that is held, so that its
/// path leads there whatever the users on the way to it do.
pub struct Place {
    pub path: PathBuf,
    _above: Held,
}

impl Place {
    /// Finds the directory `path` is in as [`reach`] does, with that mode for
    /// all that it makes.
    pub fn find(path: &Path, make: Option<u32>, trust: Trust) -> io::Result<Place> {
        let above = path.parent().unwrap_or(Path::new("/"));
        let above = reach(above, make, trust)?;
        Ok(Place {
            // `/` itself is in no directory.
            path: path
                .file_name()
                .map_or(PathBuf::from("/"), |name| above.path().join(name)),
            _above: above,
        })
    }
}

/// Removes what is at the absolute `path` with all that is in it, but nothing
/// that is mounted there. Fails where a link that a user could have put there
/// leads on: at one that is not root's or is in a directory that is not.
pub fn remove(path: &Path) -> io::Result<()> {
    if path.file_name().is_none() {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    remove_at(&Place::find(path, None, Trust::Anyone)?.path)
}

/// The same for a `path` by way of a directory that is held.
pub fn remove_at(path: &Path) -> io::Result<()> {
    struct Remover {
        mount: Option<u64>,
    }
    impl Visitor for Remover {
        fn meet(&mut self, file: &Held, step: &Step) -> io::Result<bool> {
            match step.found.is_dir() {
                true => Ok(file.mount() == self.mount),
                false => fs::remove_file(step.path).map(|()| false),
            }
        }

        fn leave(&mut self, step: &Step) -> io::Result<()> {
            fs::remove_dir(step.path)
        }
    }
    let held = Held::open(path)?;
    if !held.metadata()?.is_dir() {
        return fs::remove_file(path);
    }
    let mount = held.mount();
    let below = walk(held, PathBuf::new(), &mut Remover { mount });
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        // What is still in it says why.
        Err(error) => below.and(Err(error)),
    }
}

/// Which directories to go into in one that is a user's, besides the user's
/// own. A link that is there is never followed, whoever it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    Owner,
    /// Those of root too. A user can neither make a directory of root's nor
    /// move one there: to move a directory into another takes the right to
    /// write to it. So root has put it below that user's directory.
    Root,
    /// Any. For the same reason it is where its owner or root wanted it.
    Anyone,
}

/// Holds the directory at the absolute `path`. Fails where a user could have
/// chosen the way: at a link that is not root's, and at what is in a user's
/// directory without being trusted there. With `make`, directories that are
/// missing are made, the last with that mode.
pub fn reach(path: &Path, make: Option<u32>, trust: Trust) -> io::Result<Held> {
    let mut ahead: Vec<OsString> = names(path);
    let mut here = Held::open("/")?;
    let mut links = 0;
    while let Some(name) = ahead.pop() {
        if name == "/" {
            here = Held::open("/")?;
            continue;
        }
        let place = here.path().join(&name);
        let mut made = false;
        let next = match (Held::open(&place), make) {
            (Err(error), Some(mode)) if error.kind() == io::ErrorKind::NotFound => {
                let mode = if ahead.is_empty() { mode } else { 0o755 };
                match DirBuilder::new().mode(mode).create(&place) {
                    Ok(()) => made = true,
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                    Err(error) => return Err(error),
                }
                Held::open(&place)?
            }
            (next, _) => next?,
        };
        let (above, found) = (here.metadata()?, next.metadata()?);
        let trusted = match trust {
            Trust::Owner => made,
            Trust::Root => made || found.uid() == 0,
            Trust::Anyone => true,
        } && found.is_dir();
        if above.uid() != 0 && above.uid() != found.uid() && !trusted {
            return Err(refused("on the way is another user's file"));
        }
        if !found.is_symlink() {
            here = next;
            continue;
        }
        if found.uid() != 0 {
            return Err(refused("on the way is a user's link"));
        }
        links += 1;
        if links > LINKS_MAX {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        ahead.extend(names(&fs::read_link(&place)?));
    }
    match here.metadata()?.is_dir() {
        true => Ok(here),
        false => Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
    }
}

/// The steps to `path`, the first one last.
fn names(path: &Path) -> Vec<OsString> {
    let steps = path.components().rev();
    steps
        .filter(|step| *step != Component::CurDir)
        .map(|step| step.as_os_str().to_owned())
        .collect()
}

fn refused(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Scratch {
            let name = format!("epitaph-held-{name}-{}", std::process::id());
            let path = std::env::temp_dir().join(name);
            fs::create_dir(&path).unwrap();
            Scratch(path)
        }

        /// Nests directories, and puts a file into the last.
        fn nest(&self, name: &str, depth: usize) {
            let mut here = Held::open(&self.0).unwrap();
            for name in std::iter::once(name).chain(std::iter::repeat_n("d", depth - 1)) {
                let next = here.path().join(name);
                fs::create_dir(&next).unwrap();
                here = Held::open(next).unwrap();
            }
            fs::write(here.path().join("file"), "").unwrap();
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = remove(&self.0);
        }
    }

    #[test]
    fn a_walk_goes_deeper_than_there_are_descriptors() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` outlives the call.
        unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
        let depth = (limit.rlim_cur as usize).clamp(1024, 20_000) + 100;
        let scratch = Scratch::new("deep");
        scratch.nest("deep", depth);
        fs::write(scratch.0.join("other"), "").unwrap();
        let mut met = 0;
        let top = Held::open(&scratch.0).unwrap();
        top.each_below(|_| {
            met += 1;
            Ok(())
        })
        .unwrap();
        assert_eq!(met, depth + 2);
        remove(&scratch.0).unwrap();
        assert!(!scratch.0.exists());
    }

    #[test]
    fn a_walk_goes_on_after_an_error() {
        let scratch = Scratch::new("errors");
        for name in ["a", "b", "c"] {
            fs::create_dir(scratch.0.join(name)).unwrap();
            fs::write(scratch.0.join(name).join("file"), "").unwrap();
        }
        let mut met = 0;
        let outcome = Held::open(&scratch.0).unwrap().each_below(|_| {
            met += 1;
            Err(io::Error::from_raw_os_error(match met {
                1 => libc::ENOENT,
                2 => libc::EPERM,
                _ => libc::EIO,
            }))
        });
        assert_eq!(met, 6);
        assert_eq!(outcome.unwrap_err().raw_os_error(), Some(libc::EPERM));
    }

    #[test]
    fn a_directory_that_moves_does_not_lead_a_walk_elsewhere() {
        /// Moves the directory it is in at some depth out of the tree.
        struct Mover<'a> {
            scratch: &'a Path,
            at: usize,
            met: Vec<PathBuf>,
        }
        impl Visitor for Mover<'_> {
            fn meet(&mut self, _: &Held, step: &Step) -> io::Result<bool> {
                self.met.push(step.name.to_owned());
                if step.depth == self.at && step.path.ends_with("d") {
                    fs::rename(step.path, self.scratch.join("elsewhere/moved"))?;
                }
                Ok(true)
            }
        }
        // One near the top, whose way back is held, and one far below it.
        for at in [5, 50] {
            let scratch = Scratch::new(&format!("moved-{at}"));
            fs::create_dir_all(scratch.0.join("tree")).unwrap();
            fs::create_dir(scratch.0.join("elsewhere")).unwrap();
            fs::write(scratch.0.join("elsewhere/secret"), "").unwrap();
            let tree = Scratch(scratch.0.join("tree"));
            tree.nest("a", 100);
            tree.nest("b", 3);
            let mut mover = Mover {
                scratch: &scratch.0,
                at,
                met: Vec::new(),
            };
            let top = Held::open(&tree.0).unwrap();
            let outcome = walk(top, PathBuf::from("/top"), &mut mover);
            assert_eq!(outcome.is_err(), at == 50);
            let met = |name: &str| mover.met.iter().any(|it| it == Path::new(name));
            assert!(met("/top/a/d") && met("/top/b/d/d/file"));
            assert!(!mover.met.iter().any(|name| name.ends_with("secret")));
        }
    }

    #[test]
    fn a_users_link_on_the_way_keeps_a_file() {
        if sys::ids().0 == 0 {
            eprintln!("skipped: root's own links are followed");
            return;
        }
        let scratch = Scratch::new("way");
        fs::create_dir_all(scratch.0.join("kept/below")).unwrap();
        fs::create_dir(scratch.0.join("tree")).unwrap();
        symlink("../kept", scratch.0.join("tree/way")).unwrap();
        let error = remove(&scratch.0.join("tree/way/below")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(scratch.0.join("kept/below").exists());
        let error = remove(&scratch.0.join("missing/below")).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_link_is_removed_and_not_followed() {
        let scratch = Scratch::new("link");
        fs::create_dir_all(scratch.0.join("tree/below")).unwrap();
        fs::write(scratch.0.join("kept"), "").unwrap();
        symlink(&scratch.0, scratch.0.join("tree/below/way")).unwrap();
        remove(&scratch.0.join("tree")).unwrap();
        assert!(scratch.0.join("kept").exists() && !scratch.0.join("tree").exists());
        symlink(&scratch.0, scratch.0.join("way")).unwrap();
        remove(&scratch.0.join("way")).unwrap();
        assert!(scratch.0.join("kept").exists());
    }
}
