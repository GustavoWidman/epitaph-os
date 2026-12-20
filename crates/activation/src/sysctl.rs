//! Boot-time half of the generation's ordered sysctl.d configuration.

use serde::Deserialize;
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sysctl {
    pub program: String,
    directories: Vec<PathBuf>,
    etc: PathBuf,
    links: BTreeMap<PathBuf, PathBuf>,
    copies: BTreeMap<PathBuf, PathBuf>,
    rules: Vec<Rule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    key: String,
    value: Option<String>,
    ignore: bool,
}

impl Sysctl {
    /// Even a lower-priority addition can affect a subsequent restart.
    /// Trust links through the generation's immutable /etc tree, but
    /// compare installed copies by content.
    pub fn unchanged(&self, root: &Path) -> io::Result<bool> {
        let local = |path: &Path| root.join(path.strip_prefix("/").unwrap_or(path));
        if fs::read_link(root.join("etc/static"))? != self.etc {
            return Ok(false);
        }
        let known = |path: &Path| self.links.contains_key(path) || self.copies.contains_key(path);
        for directory in &self.directories {
            let entries = match fs::read_dir(local(directory)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                other => other?,
            };
            for entry in entries {
                let name = entry?.file_name();
                if name.as_bytes().ends_with(b".conf") && !known(&directory.join(name)) {
                    return Ok(false);
                }
            }
        }
        for (path, target) in &self.links {
            if fs::read_link(local(path))? != *target {
                return Ok(false);
            }
        }
        for (path, source) in &self.copies {
            let path = local(path);
            if !fs::symlink_metadata(&path)?.is_file() || fs::read(path)? != fs::read(source)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Continue after errors and fail the service if any write was fatal.
    pub fn apply(&self, root: &Path, mut log: impl FnMut(u8, String)) -> bool {
        let mut success = true;
        for rule in &self.rules {
            let Some(value) = &rule.value else { continue };
            let mut write = |key: &Path| {
                if let Err(error) = set(&root.join(key), value) {
                    let key = key.display();
                    let priority = match error.raw_os_error() {
                        _ if rule.ignore => 7,
                        Some(libc::EACCES | libc::EPERM | libc::EROFS) => 7,
                        Some(libc::ENOENT) => 4,
                        _ => 3,
                    };
                    success &= priority != 3;
                    let suffix = if priority == 3 { "" } else { ", ignoring" };
                    log(
                        priority,
                        format!("Couldn't write '{value}' to '{key}'{suffix}: {error}"),
                    );
                }
            };
            if !rule.key.contains(['*', '?', '[']) {
                write(Path::new(&rule.key));
                continue;
            }
            match glob(&root.join(&rule.key)) {
                Ok(paths) => {
                    for path in paths {
                        let Ok(key) = path.strip_prefix(root) else {
                            continue;
                        };
                        // Exclusions and assignments both reserve the exact key,
                        // irrespective of their position relative to this glob.
                        if !self.rules.iter().any(|r| Path::new(&r.key) == key) {
                            write(key);
                        }
                    }
                }
                Err(error) => {
                    let ignore = rule.ignore || error.kind() == io::ErrorKind::PermissionDenied;
                    success &= ignore;
                    log(
                        if ignore { 7 } else { 3 },
                        format!("Couldn't resolve glob '{}': {error}", rule.key),
                    );
                }
            }
        }
        success
    }
}

// Match sysctl_write_full: suppress redundant virtual writes, append a
// newline in the same write and accept a failed write if already set.
fn set(path: &Path, value: &str) -> io::Result<()> {
    let matches = |file: &mut File| {
        let mut current = String::new();
        file.take(value.len() as u64 + 2)
            .read_to_string(&mut current)
            .is_ok()
            && current.trim_end_matches(['\r', '\n']) == value
    };
    let update = || {
        let mut file = File::options().read(true).write(true).open(path)?;
        if matches(&mut file) {
            return Ok(());
        }
        file.rewind()?;
        file.write_all(format!("{value}\n").as_bytes())
    };
    update().or_else(|error| {
        if File::open(path).is_ok_and(|mut file| matches(&mut file)) {
            Ok(())
        } else {
            Err(error)
        }
    })
}

/// Sorted shell pattern matches, without the special . and .. entries.
fn glob(pattern: &Path) -> io::Result<Vec<PathBuf>> {
    let pattern = CString::new(pattern.as_os_str().as_bytes())?;
    let mut found = MaybeUninit::<libc::glob_t>::zeroed();
    // SAFETY: glob fills in found. Copy its C strings before globfree.
    unsafe {
        let result = libc::glob(pattern.as_ptr(), 0, None, found.as_mut_ptr());
        let mut found = found.assume_init();
        let paths = match result {
            0 => Ok((0..found.gl_pathc)
                .map(|i| CStr::from_ptr(*found.gl_pathv.add(i)).to_bytes())
                .filter(|s| !s.split(|&c| c == b'/').any(|p| matches!(p, b"." | b"..")))
                .map(|s| PathBuf::from(std::ffi::OsStr::from_bytes(s)))
                .collect()),
            libc::GLOB_NOMATCH => Ok(Vec::new()),
            libc::GLOB_NOSPACE => Err(io::Error::from_raw_os_error(libc::ENOMEM)),
            _ => Err(io::Error::last_os_error()),
        };
        libc::globfree(&mut found);
        paths
    }
}
