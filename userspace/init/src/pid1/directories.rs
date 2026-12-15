//! What a unit has the manager keep for it: the directories of
//! `StateDirectory=` and its siblings, and its credentials.

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{chown, DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use unit::config::exec::{Credential, DirectoryKind, Exec};
use unit::mounts;
use unit::words::Environment;

use super::failure::{Failure, Step, CREDENTIALS};
use super::stage::make_link;
use crate::held;

/// Where the credentials of a unit are.
pub fn credentials_directory(unit: &str) -> String {
    format!("{}/{unit}", mounts::CREDENTIALS)
}

/// Makes `path` and the directories above it.
pub fn make_directories(path: &str) -> io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
}

/// Makes the directories of the unit for `owner`. With `namespaced` the links
/// to them are made where the service sees them, not here.
pub fn directories(
    exec: &Exec,
    owner: (u32, u32),
    namespaced: bool,
    environment: &mut Environment,
) -> Result<(), Failure> {
    for (kind, directories) in DirectoryKind::ALL.into_iter().zip(&exec.directories) {
        if directories.list.is_empty() {
            continue;
        }
        // SAFETY: no pointers. The modes below are exact.
        let umask = unsafe { libc::umask(0o022) };
        let root = kind.root();
        let mut paths = Vec::new();
        for directory in &directories.list {
            let public = format!("{root}/{}", directory.path);
            let private = format!("{root}/private/{}", directory.path);
            let make = || -> io::Result<()> {
                if exec.is_private(kind) {
                    hide(&format!("{root}/private"))?;
                    settle(&public, &private)?;
                    one(&private, directories.mode, kind, owner)?;
                    if !directory.nested {
                        make_link(&private, &public)?;
                    }
                } else {
                    if kind != DirectoryKind::Configuration {
                        unsettle(&public, &private)?;
                    }
                    one(&public, directories.mode, kind, owner)?;
                }
                let links = directory.links.iter().filter(|_| !namespaced);
                for link in links {
                    make_link(&public, &format!("{root}/{link}"))?;
                }
                Ok(())
            };
            make().step(kind.exit_status(), || format!("make {public}"))?;
            paths.push(public);
        }
        // SAFETY: no pointers.
        unsafe { libc::umask(umask) };
        environment.insert(kind.variable().to_string(), paths.join(":"));
    }
    Ok(())
}

/// Makes the directory that keeps everybody but root from those in it: the
/// user they belong to exists only while the service runs, and somebody else
/// may have its number next.
fn hide(path: &str) -> io::Result<()> {
    let held = held::reach(Path::new(path), Some(0o700))?;
    let found = held.metadata()?;
    if (found.uid(), found.gid()) != (0, 0) {
        chown(held.path(), Some(0), Some(0))?;
    }
    match found.mode() & 0o7777 == 0o700 {
        true => Ok(()),
        false => fs::set_permissions(held.path(), Permissions::from_mode(0o700)),
    }
}

/// Moves a directory that a service has from a time without `DynamicUser=` to
/// where it belongs with it.
fn settle(public: &str, private: &str) -> io::Result<()> {
    let is_directory = fs::symlink_metadata(public).is_ok_and(|found| found.is_dir());
    if !is_directory || fs::symlink_metadata(private).is_ok() {
        return Ok(());
    }
    if let Some((parent, _)) = private.rsplit_once('/') {
        make_directories(parent)?;
    }
    fs::rename(public, private)
}

/// The other way round.
fn unsettle(public: &str, private: &str) -> io::Result<()> {
    if fs::read_link(public).is_err() {
        return Ok(());
    }
    match (fs::canonicalize(public), fs::canonicalize(private)) {
        (Ok(target), Ok(private)) if target == private => {
            fs::remove_file(public)?;
            fs::rename(private, public)
        }
        _ => Ok(()),
    }
}

fn one(path: &str, mode: u32, kind: DirectoryKind, (uid, gid): (u32, u32)) -> io::Result<()> {
    let directory = held::reach(Path::new(path), Some(mode))?;
    let found = directory.metadata()?;
    // `/etc` stays root's.
    if kind != DirectoryKind::Configuration && (found.uid(), found.gid()) != (uid, gid) {
        directory.give(uid, gid)?;
    }
    fs::set_permissions(directory.path(), Permissions::from_mode(mode))
}

/// Removes a directory of the unit's that does not outlive it.
pub fn remove(kind: DirectoryKind, path: &str) {
    let public = format!("{}/{path}", kind.root());
    if fs::remove_file(&public).is_err() {
        let _ = fs::remove_dir_all(&public);
    }
    let _ = fs::remove_dir_all(format!("{}/private/{path}", kind.root()));
}

pub fn credentials(
    unit: &str,
    exec: &Exec,
    (uid, gid): (u32, u32),
    environment: &mut Environment,
) -> Result<(), Failure> {
    if exec.credentials.is_empty() {
        return Ok(());
    }
    let place = credentials_directory(unit);
    let fill = || -> Result<(), Failure> {
        match fs::DirBuilder::new().mode(0o700).create(&place) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error.into()),
            _ => {}
        }
        for credential in &exec.credentials {
            let (id, value) = match credential {
                Credential::Set { id, value } => (id, value.clone()),
                Credential::Load { id, path } => {
                    let value = load(path).step(CREDENTIALS, || format!("load {path}"))?;
                    (id, value)
                }
            };
            let path = format!("{place}/{id}");
            // Another command of the unit may have left it.
            let _ = fs::remove_file(&path);
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(&path)?;
            file.write_all(&value)?;
            chown(&path, Some(uid), Some(gid))?;
        }
        chown(&place, Some(uid), Some(gid))?;
        Ok(())
    };
    fill()?;
    environment.insert("CREDENTIALS_DIRECTORY".to_string(), place.clone());
    Ok(())
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Failure {
        Failure {
            status: CREDENTIALS,
            problem: format!("set up the credentials: {error}"),
        }
    }
}

/// The contents of a file, or what a socket sends.
fn load(path: &str) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::FileTypeExt;
    const MOST: u64 = 1 << 20;
    let is_socket = fs::metadata(path)?.file_type().is_socket();
    let mut value = Vec::new();
    match is_socket {
        true => {
            let socket = std::os::unix::net::UnixStream::connect(path)?;
            socket.take(MOST).read_to_end(&mut value)?
        }
        false => File::open(path)?.take(MOST).read_to_end(&mut value)?,
    };
    Ok(value)
}
