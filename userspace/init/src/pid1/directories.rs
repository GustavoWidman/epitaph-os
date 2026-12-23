//! What a unit has the manager keep for it: the directories of
//! `StateDirectory=` and its siblings, and its credentials.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{
    chown, DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt,
};
use std::path::Path;
use std::process;

use unit::config::exec::{Credential, DirectoryKind, Exec};
use unit::mounts;
use unit::words::Environment;

use super::failure::{Failure, Step, CREDENTIALS};
use super::stage::make_link;
use crate::held::{self, Place, Trust};
use crate::sys;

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

/// Who the directories belong to that the unit has from before. A dynamic user
/// gets such a number if it can, so that nothing in them has to change owners.
pub fn owners(exec: &Exec) -> impl Iterator<Item = u32> + '_ {
    let kinds = DirectoryKind::ALL.into_iter().zip(&exec.directories);
    let given = kinds.filter(|(kind, _)| *kind != DirectoryKind::Configuration);
    given.flat_map(move |(kind, directories)| {
        let private = if exec.is_private(kind) {
            "private/"
        } else {
            ""
        };
        directories.list.iter().filter_map(move |directory| {
            let path = format!("{}/{private}{}", kind.root(), directory.path);
            Some(fs::metadata(path).ok()?.uid())
        })
    })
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
    let held = held::reach(Path::new(path), Some(0o700), Trust::Owner)?;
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
    let Some(public) = place(public)? else {
        return Ok(());
    };
    if !fs::symlink_metadata(&public.path).is_ok_and(|found| found.is_dir()) {
        return Ok(());
    }
    let private = Place::find(Path::new(private), Some(0o755), Trust::Root)?;
    if fs::symlink_metadata(&private.path).is_ok() {
        return Ok(());
    }
    fs::rename(&public.path, &private.path)
}

/// The other way round.
fn unsettle(public: &str, private: &str) -> io::Result<()> {
    let Some(public) = place(public)? else {
        return Ok(());
    };
    if fs::read_link(&public.path).is_err() {
        return Ok(());
    }
    let Some(private) = place(private)? else {
        return Ok(());
    };
    let target = fs::metadata(&public.path);
    match (target, fs::symlink_metadata(&private.path)) {
        (Ok(target), Ok(found)) if (target.dev(), target.ino()) == (found.dev(), found.ino()) => {
            fs::remove_file(&public.path)?;
            fs::rename(&private.path, &public.path)
        }
        _ => Ok(()),
    }
}

/// Finds the directory `path` is in, if it is there.
fn place(path: &str) -> io::Result<Option<Place>> {
    match Place::find(Path::new(path), None, Trust::Root) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        found => found.map(Some),
    }
}

fn one(path: &str, mode: u32, kind: DirectoryKind, (uid, gid): (u32, u32)) -> io::Result<()> {
    // A service seldom writes its configuration: who made the directory
    // decides whose it is.
    if kind == DirectoryKind::Configuration && fs::symlink_metadata(path).is_ok() {
        return fs::metadata(path).map(drop);
    }
    if (uid, gid) != (0, 0) {
        // Whatever keeps this from working fails below too, or does not matter.
        let _ = appear(Path::new(path), mode, (uid, gid));
    }
    let directory = held::reach(Path::new(path), Some(mode), Trust::Root)?;
    let found = directory.metadata()?;
    if (found.uid(), found.gid()) != (uid, gid) {
        directory.give(uid, gid)?;
    }
    fs::set_permissions(directory.path(), Permissions::from_mode(mode))
}

/// Makes the directory `path`, if nothing is there, under another name and
/// gives it its name once it is the owner's. A program of that user that looks
/// for a file in it finds no directory or its own, never one of root's that
/// it may not search: `logrotate` fails at that, but not at a missing file.
fn appear(path: &Path, mode: u32, (uid, gid): (u32, u32)) -> io::Result<()> {
    let (Some(above), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(());
    };
    let above = held::reach(above, Some(0o755), Trust::Root)?;
    let place = above.path().join(name);
    // Where others can rename files the other name would not be safe.
    let found = above.metadata()?;
    let is_roots = found.uid() == 0 && found.mode() & 0o022 == 0;
    if !is_roots || fs::symlink_metadata(&place).is_ok() {
        return Ok(());
    }
    let name = name.to_string_lossy();
    let hidden = above.path().join(format!(".{name}.{}", process::id()));
    fs::DirBuilder::new().mode(0o700).create(&hidden)?;
    let finish = || {
        chown(&hidden, Some(uid), Some(gid))?;
        fs::set_permissions(&hidden, Permissions::from_mode(mode))?;
        sys::rename_new(&hidden, &place)
    };
    finish().inspect_err(|_| {
        let _ = fs::remove_dir(&hidden);
    })
}

/// Removes a directory of the unit's that does not outlive it.
pub fn remove(kind: DirectoryKind, path: &str) {
    for path in [
        format!("{}/{path}", kind.root()),
        format!("{}/private/{path}", kind.root()),
    ] {
        let _ = held::remove(Path::new(&path));
    }
}

/// Removes what there is at `paths`, going on after one that stays.
pub fn clean(paths: &[String]) -> Result<(), Failure> {
    let mut problems = Vec::new();
    for path in paths {
        match held::remove(Path::new(path)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                problems.push(format!("{path}: {error}"));
            }
            _ => {}
        }
    }
    match problems.is_empty() {
        true => Ok(()),
        false => Err(Failure {
            status: 1,
            problem: format!("cannot remove {}", problems.join(", ")),
        }),
    }
}

pub fn credentials(
    unit: &str,
    fresh: bool,
    exec: &Exec,
    (uid, gid): (u32, u32),
    environment: &mut Environment,
) -> Result<(), Failure> {
    if exec.credentials.is_empty() {
        return Ok(());
    }
    let place = credentials_directory(unit);
    environment.insert("CREDENTIALS_DIRECTORY".to_string(), place.clone());
    if !fresh {
        return Ok(());
    }
    let mut values = Credentials::default();
    // A later setting of an ID replaces an earlier one of the same kind.
    let mut loaded = BTreeSet::new();
    for credential in exec.credentials.iter().rev() {
        if let Credential::Load { id, path } = credential {
            if !loaded.insert(id) {
                continue;
            }
            let result = values.load(id, Path::new(path));
            if result
                .as_ref()
                .is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
                && exec
                    .credentials
                    .iter()
                    .any(|c| matches!(c, Credential::Set { id: fallback, .. } if fallback == id))
            {
                continue;
            }
            result.step(CREDENTIALS, || format!("load {path}"))?;
        }
    }
    // SetCredential supplies a default, independent of declaration order.
    for credential in exec.credentials.iter().rev() {
        if let Credential::Set { id, value } = credential {
            values.insert(id, value.as_slice())?;
        }
    }

    // Do not expose a stale optional credential from a previous setup.
    match fs::remove_dir_all(&place) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    fs::DirBuilder::new().mode(0o700).create(&place)?;
    for (id, value) in values.files {
        let path = Path::new(&place).join(id);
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
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Failure {
        Failure {
            status: CREDENTIALS,
            problem: format!("set up the credentials: {error}"),
        }
    }
}

#[derive(Default)]
struct Credentials {
    files: BTreeMap<String, Vec<u8>>,
    size: usize,
}

impl Credentials {
    fn insert(&mut self, id: &str, source: impl Read) -> io::Result<()> {
        if self.files.contains_key(id) {
            return Ok(());
        }
        const LIMIT: usize = 1 << 20;
        let mut value = Vec::new();
        source
            .take((LIMIT - self.size + 1) as u64)
            .read_to_end(&mut value)?;
        self.size += value.len() + id.len();
        if self.size > LIMIT {
            return Err(io::Error::from_raw_os_error(libc::E2BIG));
        }
        self.files.insert(id.to_owned(), value);
        Ok(())
    }

    fn load(&mut self, id: &str, path: &Path) -> io::Result<()> {
        if !path.is_absolute() {
            // A name may be inherited from PID 1 or installed in a store.
            // Missing names are optional. Only ENOENT permits falling through.
            let inherited = std::env::var_os("CREDENTIALS_DIRECTORY")
                .filter(|path| Path::new(path).is_absolute())
                .unwrap_or_else(|| "/run/credentials/@system".into());
            for dir in [
                Path::new(&inherited),
                Path::new("/etc/credstore"),
                Path::new("/run/credstore"),
                Path::new("/usr/lib/credstore"),
            ] {
                match File::open(dir.join(path)) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    file => return self.insert(id, file?),
                }
            }
            return Ok(());
        }
        let kind = fs::metadata(path)?.file_type();
        if kind.is_dir() {
            self.directory(id, &held::Held::from(File::open(path)?))
        } else if kind.is_socket() {
            self.insert(id, std::os::unix::net::UnixStream::connect(path)?)
        } else {
            self.insert(id, File::open(path)?)
        }
    }

    /// Flatten the relative path into the ID. A link to the source is
    /// allowed, but links within the tree must never be followed.
    fn directory(&mut self, prefix: &str, dir: &held::Held) -> io::Result<()> {
        let mut entries = dir.entries()?;
        entries.sort();
        for path in entries {
            let file = match held::Held::open(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                file => file?,
            };
            let kind = file.metadata()?.file_type();
            if !(kind.is_dir() || kind.is_file() || kind.is_socket()) {
                continue;
            }
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or(io::ErrorKind::InvalidData)?;
            let id = format!("{prefix}_{name}");
            if id.len() > 255 {
                return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
            }
            if kind.is_dir() {
                self.directory(&id, &file)?;
            } else if kind.is_socket() {
                self.insert(&id, std::os::unix::net::UnixStream::connect(&path)?)?;
            } else {
                self.insert(&id, File::open(file.path())?)?;
            }
        }
        Ok(())
    }
}
