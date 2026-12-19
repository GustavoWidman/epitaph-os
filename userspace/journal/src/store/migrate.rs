//! Migrate immutable segments without changing IDs, offsets or cursors.
//! A crash between publish and unlink leaves two byte-identical names.
use super::*;
use crate::directory::trusted;
use crate::history::State;
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::io::{Read, Seek, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

const CHUNK: usize = 64 << 10;

fn open(dir: &Directory, name: &str, expected: &Metadata) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.path().join(name))?;
    let actual = file.metadata()?;
    if !trusted(&actual)
        || expected.dev() != actual.dev()
        || expected.ino() != actual.ino()
        || expected.len() != actual.len()
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(file)
}

fn verify(from: &mut File, to: &mut File, size: u64) -> io::Result<()> {
    if from.metadata()?.len() != size || to.metadata()?.len() != size {
        return Err(io::ErrorKind::InvalidData.into());
    }
    from.rewind()?;
    to.rewind()?;
    let mut a = vec![0; CHUNK];
    let mut b = vec![0; CHUNK];
    let mut left = size;
    while left != 0 {
        let n = left.min(CHUNK as u64) as usize;
        from.read_exact(&mut a[..n])?;
        to.read_exact(&mut b[..n])?;
        if a[..n] != b[..n] {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        left -= n as u64;
    }
    Ok(())
}

impl Store {
    fn place(&self, from: &mut File, name: &str, size: u64) -> io::Result<()> {
        let path = self.dir.path();
        match fs::symlink_metadata(path.join(name)) {
            Ok(meta) => {
                let mut existing = open(&self.dir, name, &meta)?;
                verify(from, &mut existing, size)?;
                existing.sync_all()?;
                return self.dir.fd.sync_all();
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let tmp = format!(".copy-{name}.tmp");
        let temp = path.join(&tmp);
        if let Ok(meta) = fs::symlink_metadata(&temp) {
            self.dir.remove(&tmp, &meta)?
        }
        if size > self.metrics.file_limit {
            return Err(io::Error::from_raw_os_error(libc::EFBIG));
        }
        let free = filesystem(&self.dir.fd)?.1;
        if self
            .metrics
            .growth(0, size, size, free, page_size()?)
            .is_none()
        {
            return Err(io::Error::from_raw_os_error(libc::ENOSPC));
        }
        let mut file = File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        let meta = file.metadata()?;
        let result = (|| {
            self.settings.access.prepare(&file, Target::System)?;
            let mut buf = vec![0; CHUNK];
            let mut left = size;
            while left != 0 {
                let n = left.min(CHUNK as u64) as usize;
                from.read_exact(&mut buf[..n])?;
                file.write_all(&buf[..n])?;
                #[cfg(feature = "crash-test")]
                crate::crash_point("copy");
                left -= n as u64;
            }
            file.sync_all()?;
            verify(from, &mut file, size)?;
            self.dir.move_file(&tmp, &meta, name)
        })();
        if result.is_err() {
            let _ = self.dir.remove(&tmp, &meta);
        }
        result
    }

    /// Both stores belong to the same writer. Neither runs vacuum during
    /// the copy. Return the names left in the runtime directory so one
    /// unplaceable segment cannot keep subsequent records out of /var.
    pub fn migrate(&mut self, destination: &mut Store, now: u64) -> io::Result<Vec<OsString>> {
        if self.location != Location::Runtime
            || destination.location != Location::Persistent
            || self.settings.machine != destination.settings.machine
            || self.settings.boot != destination.settings.boot
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.rotate_one(Target::System, now)?;
        let mut segments = Vec::new();
        let mut retained = Vec::new();
        for entry in fs::read_dir(self.dir.path())? {
            let entry = entry?;
            let name = entry.file_name();
            if !name.as_encoded_bytes().ends_with(b".journal") {
                continue;
            }
            // An initrd may use a different sequence domain. Authenticate
            // the name against its own header, independent of our boot ID.
            if let (Some(text), Ok(meta)) = (name.to_str(), entry.metadata()) {
                if let Ok(State::Closed(head)) = self.dir.state(text, &meta) {
                    if text == head.archive("system") {
                        segments.push((head, text.to_owned(), meta));
                        continue;
                    }
                }
            }
            retained.push(name);
        }
        segments.sort_unstable_by_key(|(head, _, _)| (head.domain.bytes(), head.sequence));
        for (_, name, meta) in segments {
            let result = open(&self.dir, &name, &meta)
                .and_then(|mut file| destination.place(&mut file, &name, meta.len()))
                .and_then(|()| self.dir.remove(&name, &meta));
            if result.is_err() {
                retained.push(name.into());
            }
        }
        destination.vacuum(now)?;
        Ok(retained)
    }
}
