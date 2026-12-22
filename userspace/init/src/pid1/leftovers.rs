//! Removing what a service leaves behind that does not go with its
//! processes: the IPC objects of its user, and its private directories.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::held::{self, Held};

/// A user and a group, whose objects go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Owner {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl Owner {
    fn has(self, uid: u32, gid: u32) -> bool {
        self.uid == Some(uid) || self.gid == Some(gid)
    }

    /// Removes the System V objects, the POSIX shared memory and the message
    /// queues that the user or the group owns.
    pub fn remove_ipc(self) {
        self.remove_objects("shm", |id| {
            // SAFETY: no pointers are read for this command.
            unsafe { libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut()) };
        });
        self.remove_objects("sem", |id| {
            // SAFETY: as above.
            unsafe { libc::semctl(id, 0, libc::IPC_RMID) };
        });
        self.remove_objects("msg", |id| {
            // SAFETY: as above.
            unsafe { libc::msgctl(id, libc::IPC_RMID, std::ptr::null_mut()) };
        });
        self.remove_files("/dev/shm");
        self.remove_files("/dev/mqueue");
    }

    /// Goes through a table of `/proc/sysvipc`, whose second column is the
    /// ID and whose first line names the others.
    fn remove_objects(self, kind: &str, remove: impl Fn(i32)) {
        let table = fs::read_to_string(format!("/proc/sysvipc/{kind}")).unwrap_or_default();
        let mut lines = table.lines().map(str::split_whitespace);
        let Some(at) = lines
            .next()
            .and_then(|mut names| names.position(|name| name == "uid"))
        else {
            return;
        };
        for line in lines {
            let fields: Vec<&str> = line.collect();
            let number = |index: usize| fields.get(index)?.parse::<u32>().ok();
            let id = fields.get(1).and_then(|id| id.parse().ok());
            if let (Some(id), Some(uid), Some(gid)) = (id, number(at), number(at + 1)) {
                if self.has(uid, gid) {
                    remove(id);
                }
            }
        }
    }

    fn remove_files(self, directory: impl AsRef<Path>) {
        let Ok(held) = Held::open(directory) else {
            return;
        };
        for path in held.entries().unwrap_or_default() {
            let Ok(found) = fs::symlink_metadata(&path) else {
                continue;
            };
            if found.is_dir() {
                self.remove_files(&path);
            }
            if self.has(found.uid(), found.gid()) {
                let _ = match found.is_dir() {
                    true => fs::remove_dir(&path),
                    false => fs::remove_file(&path),
                };
            }
        }
    }
}

/// Removes `directories` in a process of its own: they may hold any number of
/// files, and the manager has others to look after.
pub fn remove_directories(directories: &[String]) {
    if directories.is_empty() {
        return;
    }
    // SAFETY: this process has one thread, so the child may do anything.
    match unsafe { libc::fork() } {
        0 => {
            for directory in directories {
                let _ = held::remove(Path::new(directory));
            }
            // SAFETY: ends this process without running what its parent
            // registered.
            unsafe { libc::_exit(0) };
        }
        -1 => {
            for directory in directories {
                let _ = held::remove(Path::new(directory));
            }
        }
        // Nobody waits for it but the loop that takes every child.
        _ => {}
    }
}
