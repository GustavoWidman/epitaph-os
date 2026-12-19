//! Journal ownership and Linux POSIX access ACLs. The directory tree is
//! walked one component at a time without following links.
use std::fs::{self, File, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

use crate::access::Access;
use crate::directory::Target;

fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

pub(crate) fn component(parent: &File, name: &str, create: bool) -> io::Result<File> {
    let meta = parent.metadata()?;
    if meta.uid() != 0
        || !meta.is_dir()
        || meta.mode() & 0o022 != 0
        || name.contains('/')
        || matches!(name, "." | "..")
    {
        return Err(denied());
    }
    let path = format!("/proc/self/fd/{}/{name}", parent.as_raw_fd());
    let open = || {
        File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&path)
    };
    let dir = match open() {
        Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o755).create(&path)?;
            let dir = open()?;
            dir.sync_all()?;
            parent.sync_all()?;
            dir
        }
        result => result?,
    };
    let meta = dir.metadata()?;
    if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(denied());
    }
    Ok(dir)
}

impl Access {
    pub(crate) fn directory(&self, file: &File) -> io::Result<()> {
        let mode = if self.group.is_some() { 0o2755 } else { 0o2700 };
        self.owner(file, mode)?;
        file.sync_all()
    }

    pub(crate) fn prepare(&self, file: &File, target: Target) -> io::Result<()> {
        self.owner(file, if self.group.is_some() { 0o640 } else { 0o600 })?;
        if let Target::User(uid) = target {
            self.group.ok_or_else(denied)?;
            let bytes = read_acl(file)?;
            let wanted = with_user(&bytes, uid)?;
            // SAFETY: the descriptor and ACL byte slice remain live.
            if unsafe {
                libc::fsetxattr(
                    file.as_raw_fd(),
                    ACL.as_ptr(),
                    wanted.as_ptr().cast(),
                    wanted.len(),
                    0,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            if read_acl(file)? != wanted || file.metadata()?.mode() & 0o7777 != 0o640 {
                return Err(denied());
            }
        }
        Ok(())
    }

    fn owner(&self, file: &File, mode: u32) -> io::Result<()> {
        let gid = self.group.unwrap_or(0);
        // SAFETY: fchown uses only the live descriptor and integer IDs.
        if unsafe { libc::fchown(file.as_raw_fd(), 0, gid) } < 0 {
            return Err(io::Error::last_os_error());
        }
        file.set_permissions(Permissions::from_mode(mode))?;
        let meta = file.metadata()?;
        if meta.uid() != 0 || meta.gid() != gid || meta.mode() & 0o7777 != mode {
            return Err(denied());
        }
        Ok(())
    }
}

const ACL: &std::ffi::CStr = c"system.posix_acl_access";

fn read_acl(file: &File) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; 65536];
    // SAFETY: at most the capacity of the supplied buffer is written.
    let n = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            ACL.as_ptr(),
            bytes.as_mut_ptr().cast(),
            bytes.len(),
        )
    };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENODATA) {
            return Ok(Vec::new());
        }
        return Err(e);
    }
    bytes.truncate(n as usize);
    Ok(bytes)
}

// Linux's ACL xattr is a little-endian version followed by tag, permissions
// and ID tuples. Retain inherited administration entries under a read mask.
fn with_user(existing: &[u8], uid: u32) -> io::Result<Vec<u8>> {
    let version = 2u32.to_le_bytes();
    let mut entries = vec![
        (1u16, u32::MAX, 6u16),
        (2, uid, 4),
        (4, u32::MAX, 4),
        (16, u32::MAX, 4),
        (32, u32::MAX, 0),
    ];
    if !existing.is_empty() {
        let encoded = existing.strip_prefix(&version).ok_or_else(denied)?;
        let (items, rest) = encoded.as_chunks::<8>();
        if !rest.is_empty() {
            return Err(denied());
        }
        for e in items {
            let tag = u16::from_le_bytes([e[0], e[1]]);
            let perm = u16::from_le_bytes([e[2], e[3]]);
            let id = u32::from_le_bytes(e[4..].try_into().unwrap());
            match tag {
                2 if id != uid => entries.push((tag, id, perm)),
                8 => entries.push((tag, id, perm)),
                1 | 2 | 4 | 16 | 32 => {}
                _ => return Err(denied()),
            }
        }
    }
    entries.sort_unstable();
    let mut bytes = version.to_vec();
    for (tag, id, perm) in entries {
        bytes.extend(tag.to_le_bytes());
        bytes.extend(perm.to_le_bytes());
        bytes.extend(id.to_le_bytes());
    }
    Ok(bytes)
}
