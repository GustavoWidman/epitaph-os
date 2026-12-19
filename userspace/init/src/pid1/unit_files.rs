//! The files the manager creates through the systemd API.

use std::fs::{self, File};
use std::io;
use std::os::fd::OwnedFd;

use unit::config::Source;
use unit::load::TRANSIENT;
use unit::name::Name;

use crate::sys;

/// The manager builds paths only from its search directories, checked
/// unit names and known directive names. Pin each component on the way.
fn directory(path: &str, create: bool) -> io::Result<OwnedFd> {
    let mut dir = OwnedFd::from(File::open("/")?);
    for part in path.trim_start_matches('/').split('/') {
        if matches!(part, "" | "." | "..") {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        dir = sys::directory_at(&dir, part, create)?;
    }
    Ok(dir)
}

pub(super) fn write(file: &Source) -> io::Result<()> {
    let (parent, name) = file
        .path
        .rsplit_once('/')
        .ok_or(io::ErrorKind::InvalidInput)?;
    sys::replace_at(&directory(parent, true)?, name, &file.text)
}

pub(super) fn remove(name: &Name) -> io::Result<()> {
    let root = directory(TRANSIENT, false)?;
    sys::remove_at(&root, name.as_str(), false)?;
    let sub = format!("{name}.d");
    let dir = match sys::directory_at(&root, &sub, false) {
        Ok(dir) => dir,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in fs::read_dir(format!("{TRANSIENT}/{sub}"))? {
        let entry = entry?;
        if let Some(file) = entry.file_name().to_str() {
            if file.starts_with("50-") && file.ends_with(".conf") {
                sys::remove_at(&dir, file, false)?;
            }
        }
    }
    sys::remove_at(&root, &sub, true)
}
