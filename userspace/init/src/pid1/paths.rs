//! Watching the paths of path units with inotify.

use std::fs;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::Path;

use unit::config::trigger::Watch;

use crate::sys::{self, c_string};

/// What tells that a watched path itself changed.
const CHANGED: u32 = libc::IN_CLOSE_WRITE
    | libc::IN_CREATE
    | libc::IN_DELETE
    | libc::IN_MOVED_TO
    | libc::IN_MOVED_FROM
    | libc::IN_ATTRIB
    | libc::IN_DELETE_SELF
    | libc::IN_MOVE_SELF;

/// What tells that a directory on the way to it did.
const ABOVE: u32 = libc::IN_CREATE | libc::IN_MOVED_TO | libc::IN_DELETE_SELF | libc::IN_MOVE_SELF;

/// The paths of one unit.
pub struct Paths {
    inotify: OwnedFd,
    paths: Vec<(Watch, String)>,
    /// The watches that are on a path itself, and what is there.
    targets: Vec<(i32, usize)>,
    present: Vec<bool>,
}

impl Paths {
    pub fn new(paths: Vec<(Watch, String)>) -> io::Result<Paths> {
        // SAFETY: no pointers.
        let inotify =
            sys::owned(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })?;
        let mut watched = Paths {
            inotify,
            paths,
            targets: Vec::new(),
            present: Vec::new(),
        };
        watched.arm();
        watched.present = watched.look();
        Ok(watched)
    }

    pub fn descriptor(&self) -> &OwnedFd {
        &self.inotify
    }

    /// Watches each path and the directories above it, as far as they exist.
    fn arm(&mut self) {
        self.targets.clear();
        for (index, (watch, path)) in self.paths.iter().enumerate() {
            let fixed = match watch {
                // The names before the first wildcard are fixed.
                Watch::ExistsGlob => {
                    let wild = path.find(['*', '?', '[']).unwrap_or(path.len());
                    &path[..path[..wild].rfind('/').unwrap_or(0).max(1)]
                }
                _ => path,
            };
            let mask = match watch {
                Watch::Modified => CHANGED | libc::IN_MODIFY,
                _ => CHANGED,
            };
            let add = |path: &Path, mask: u32| {
                let path = c_string(&path.to_string_lossy());
                let fd = self.inotify.as_raw_fd();
                // SAFETY: `path` outlives the call.
                unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask | libc::IN_MASK_ADD) }
            };
            let fixed = Path::new(fixed);
            for above in fixed.ancestors().skip(1) {
                add(above, ABOVE);
            }
            let target = add(fixed, mask);
            if target >= 0 {
                self.targets.push((target, index));
            }
        }
    }

    fn look(&self) -> Vec<bool> {
        self.paths
            .iter()
            .map(|(watch, path)| match watch {
                Watch::ExistsGlob => !sys::glob(path).is_empty(),
                Watch::DirectoryNotEmpty => not_empty(path),
                _ => Path::new(path).exists(),
            })
            .collect()
    }

    /// Whether a path is there as the unit asks.
    pub fn holds(&self) -> bool {
        let waits = |watch: &Watch| !matches!(watch, Watch::Changed | Watch::Modified);
        self.paths
            .iter()
            .zip(&self.present)
            .any(|((watch, _), present)| waits(watch) && *present)
    }

    /// Takes in what happened. Returns whether a path changed that the unit
    /// watches for changes.
    pub fn read(&mut self) -> bool {
        self.read_with(|_| {})
    }

    /// Report the names changed inside a watched directory. None indicates
    /// that the directory itself changed or the queue lost events.
    pub fn read_with(&mut self, mut changed: impl FnMut(Option<&str>)) -> bool {
        #[repr(C, align(8))]
        struct Buffer([u8; 4096]);
        let mut buffer = Buffer([0; 4096]);
        let mut touched = Vec::new();
        let mut overflow = false;
        loop {
            let fd = self.inotify.as_raw_fd();
            // SAFETY: the pointer and length are those of `buffer`.
            let count = unsafe { libc::read(fd, buffer.0.as_mut_ptr().cast(), buffer.0.len()) };
            let Some(count) = usize::try_from(count).ok().filter(|count| *count > 0) else {
                break;
            };
            let mut at = 0;
            while at + mem::size_of::<libc::inotify_event>() <= count {
                // SAFETY: the kernel put a whole event here, aligned.
                let event = unsafe {
                    buffer
                        .0
                        .as_ptr()
                        .add(at)
                        .cast::<libc::inotify_event>()
                        .read_unaligned()
                };
                touched.push(event.wd);
                at += mem::size_of::<libc::inotify_event>();
                let end = at + event.len as usize;
                if event.mask & libc::IN_Q_OVERFLOW != 0 {
                    overflow = true;
                    changed(None);
                } else if self.targets.iter().any(|&(wd, _)| wd == event.wd) {
                    let name = buffer.0[at..end]
                        .split(|&b| b == 0)
                        .next()
                        .unwrap_or_default();
                    changed(std::str::from_utf8(name).ok().filter(|s| !s.is_empty()));
                }
                at = end;
            }
        }
        let before = mem::take(&mut self.present);
        let hit: Vec<usize> = self
            .targets
            .iter()
            .filter(|(watch, _)| touched.contains(watch))
            .map(|(_, index)| *index)
            .collect();
        self.arm();
        self.present = self.look();
        if before != self.present {
            changed(None);
        }
        overflow
            || self.paths.iter().enumerate().any(|(index, (watch, _))| {
                matches!(watch, Watch::Changed | Watch::Modified)
                    && (hit.contains(&index) || before[index] != self.present[index])
            })
    }
}

pub fn not_empty(path: &str) -> bool {
    fs::read_dir(path).is_ok_and(|mut entries| entries.next().is_some())
}

/// Whether a mount point is at `path`: what is there is on another device
/// than its parent, or the kernel lists a mount there.
pub fn is_mount_point(path: &str) -> bool {
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let path = match fs::canonicalize(path) {
        Ok(path) => path.to_string_lossy().into_owned(),
        Err(_) => return false,
    };
    mounts
        .lines()
        .filter_map(|line| line.split(' ').nth(4))
        .any(|place| unescape(place) == path)
}

/// A path as the kernel's tables print it, with `\040` for a space.
pub fn unescape(text: &str) -> String {
    let mut bytes = Vec::new();
    let mut rest = text.as_bytes();
    while let [byte, tail @ ..] = rest {
        let code = tail
            .get(..3)
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 8).ok())
            .filter(|_| *byte == b'\\');
        bytes.push(code.unwrap_or(*byte));
        rest = if code.is_some() { &tail[3..] } else { tail };
    }
    String::from_utf8_lossy(&bytes).into_owned()
}
