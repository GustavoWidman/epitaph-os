//! Linux backing for a journal in a caller-owned directory. The mapping
//! covers only space reserved with fallocate, never a foreign file.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::ptr::NonNull;
use std::slice;

use unit::journal::Id;

use crate::format::Layout;
use crate::policy::Metrics;
use crate::vacuum::{filesystem, page_size};
use crate::{Storage, WriteError, Writer};

pub struct FileOptions {
    pub limit: u64,
    pub metrics: Option<Metrics>,
    pub compress: Option<u64>,
}

pub struct Mapping {
    pub(crate) file: File,
    base: NonNull<u8>,
    size: usize,
    // Reservation can succeed even if installing the larger mapping fails.
    allocated: usize,
    metrics: Option<Metrics>,
}

// SAFETY: the mapping owns its file and the entire mapped range. Access
// borrows that owner, and neither the mapping nor its teardown is bound to
// the creating thread. A rotation transfers sole ownership to the closer.
unsafe impl Send for Mapping {}

impl Mapping {
    fn unmap(&self) {
        if self.size != 0 {
            // SAFETY: this is the complete mapping still owned by self.
            unsafe { libc::munmap(self.base.as_ptr().cast(), self.size) };
        }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        self.unmap();
    }
}

impl Storage for Mapping {
    fn bytes(&self) -> &[u8] {
        // SAFETY: the file is never shrunk. The initial empty mapping uses
        // a non-null dangling pointer and all subsequent ones are live.
        unsafe { slice::from_raw_parts(self.base.as_ptr(), self.size) }
    }

    fn bytes_mut(&mut self) -> &mut [u8] {
        // SAFETY: the mapping lives for this borrow and has one writer.
        unsafe { slice::from_raw_parts_mut(self.base.as_ptr(), self.size) }
    }

    fn grow(&mut self, size: usize) -> io::Result<()> {
        if size <= self.size || size > u32::MAX as usize {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let fd = self.file.as_raw_fd();
        if size > self.allocated {
            let start = self.allocated;
            // SAFETY: fallocate uses only integer arguments.
            let rc = unsafe { libc::fallocate(fd, 0, start as _, (size - start) as _) };
            if rc < 0 {
                return Err(io::Error::last_os_error());
            }
            self.allocated = size;
        }
        let size = self.allocated;
        // SAFETY: all bytes have backing storage and the file descriptor
        // remains open. Keep the old mapping if replacement fails.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            )
        };
        if base == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(base) = NonNull::new(base.cast()) else {
            // SAFETY: mmap succeeded but returned an address unusable by Rust.
            unsafe { libc::munmap(base, size) };
            return Err(io::Error::other("null journal mapping"));
        };
        self.unmap();
        self.base = base;
        self.size = size;
        Ok(())
    }

    fn reserve(&mut self, required: usize, preferred: usize) -> io::Result<()> {
        let Some(metrics) = self.metrics else {
            return self.grow(preferred);
        };
        let (_, available) = filesystem(&self.file)?;
        let page = page_size()?;
        let size = metrics
            .growth(
                self.size as u64,
                required as u64,
                preferred as u64,
                available,
                page,
            )
            .ok_or_else(|| io::Error::from_raw_os_error(libc::ENOSPC))?;
        let minimum = required.next_multiple_of(page as usize);
        match self.grow(size as usize) {
            // Quotas and concurrent users may leave less than statvfs
            // reported. Try just the pages needed by this complete plan.
            Err(e)
                if size as usize > minimum
                    && matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT)) =>
            {
                self.grow(minimum)
            }
            result => result,
        }
    }

    fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }

    fn sync_data(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    fn notify(&self) -> io::Result<()> {
        // Stores through MAP_SHARED do not themselves generate IN_MODIFY.
        self.file.set_len(self.allocated as u64)
    }
}

impl Writer<Mapping> {
    /// Create a private file, make its empty header durable, and install it
    /// without replacing an existing name. The directory must be trusted.
    pub fn create(
        directory: &File,
        name: &str,
        machine: Id,
        boot: Id,
        limit: u64,
    ) -> Result<Self, WriteError> {
        Self::create_with(
            directory,
            name,
            machine,
            boot,
            FileOptions {
                limit,
                metrics: None,
                compress: crate::config::Config::default().compress,
            },
            |_| Ok(()),
        )
    }

    pub fn create_with(
        directory: &File,
        name: &str,
        machine: Id,
        boot: Id,
        options: FileOptions,
        prepare: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<Self, WriteError> {
        Self::install(directory, name, machine, boot, options, false, prepare)
    }

    pub(crate) fn install(
        directory: &File,
        name: &str,
        machine: Id,
        boot: Id,
        options: FileOptions,
        for_append: bool,
        prepare: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<Self, WriteError> {
        if name.contains('/') || !name.ends_with(".journal") {
            return Err(io::Error::from(io::ErrorKind::InvalidInput).into());
        }
        let name = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let (file_id, layout) = options.layout(machine, boot)?;
        let temp = CString::new(format!(".{file_id}.tmp")).unwrap();
        let fd = directory.as_raw_fd();
        let flags =
            libc::O_RDWR | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW;
        // SAFETY: temp remains a terminated, single-component filename.
        let raw = unsafe { libc::openat(fd, temp.as_ptr(), flags, 0o600 as libc::c_uint) };
        if raw < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: openat gave us a new descriptor.
        let file = unsafe { File::from_raw_fd(raw) };
        let prepared = options.initialize(file, layout, for_append, prepare);
        let result = prepared.and_then(|writer| {
            // SAFETY: both names and the directory remain live across renameat2.
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    fd,
                    temp.as_ptr(),
                    fd,
                    name.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if rc < 0 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(writer)
        });
        if result.is_err() {
            // SAFETY: only our exclusive temporary name is removed.
            unsafe { libc::unlinkat(fd, temp.as_ptr(), 0) };
        }
        let writer = result?;
        directory.sync_all()?;
        Ok(writer)
    }
}

/// The kernel's `random/uuid` would say as much, but a writer that Landlock
/// confines loses access to it: a rule holds for an inode, and `/proc/sys` has
/// another one for the same name once memory was short.
pub(crate) fn random_id() -> io::Result<Id> {
    let mut bytes = [0u8; 16];
    // SAFETY: bytes is writable for the size passed to getrandom.
    let count =
        unsafe { libc::getrandom(bytes.as_mut_ptr().cast(), bytes.len(), libc::GRND_INSECURE) };
    if count < 0 {
        return Err(io::Error::last_os_error());
    }
    // The kernel never cuts so short a request.
    if count as usize != bytes.len() {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(Id::version4(bytes))
}

impl FileOptions {
    fn layout(&self, machine: Id, boot: Id) -> Result<(Id, Layout), WriteError> {
        let file_id = random_id()?;
        let FileOptions {
            limit,
            metrics,
            compress,
        } = *self;
        let limit = metrics.map_or(limit, |m| m.file_limit.min(limit));
        let mut layout = Layout::new(file_id, machine, boot, limit, page_size()? as usize)?
            .table_limit(metrics.map_or(limit, |m| m.table_limit));
        layout.compress = compress;
        Ok((file_id, layout))
    }

    fn initialize(
        &self,
        file: File,
        layout: Layout,
        for_append: bool,
        prepare: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<Writer<Mapping>, WriteError> {
        let mapping = Mapping {
            file,
            base: NonNull::dangling(),
            size: 0,
            allocated: 0,
            metrics: self.metrics,
        };
        Writer::prepare(mapping, layout, for_append, |storage| {
            prepare(&storage.file)
        })
    }

    /// The filesystem reclaims this inode on close or crash until linkat
    /// installs it. No visible name or directory mutation belongs to the helper.
    pub(crate) fn spare(
        self,
        directory: &File,
        machine: Id,
        boot: Id,
        used: u64,
        prepare: impl FnOnce(&File) -> io::Result<()>,
    ) -> Result<Writer<Mapping>, WriteError> {
        let (_, layout) = self.layout(machine, boot)?;
        if let Some(metrics) = self.metrics {
            let available = filesystem(directory)?.1;
            let size = layout.minimum() as u64;
            // Leave enough space above KeepFree for a foreground open
            // that races this one, and never speculate past MaxUse.
            if available.saturating_sub(metrics.keep_free) < 2 * size
                || (metrics.max_use > 0 && metrics.max_use.saturating_sub(used) < size)
            {
                return Err(io::Error::from_raw_os_error(libc::ENOSPC).into());
            }
        }
        // SAFETY: the held directory and static dot name are live across openat.
        let flags = libc::O_TMPFILE | libc::O_RDWR | libc::O_CLOEXEC;
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c".".as_ptr(),
                flags,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().into());
        }
        // SAFETY: openat returned a new owned descriptor.
        let file = unsafe { File::from_raw_fd(fd) };
        let writer = self.initialize(file, layout, true, prepare)?;
        #[cfg(feature = "crash-test")]
        crate::crash_point("spare");
        Ok(writer)
    }
}

impl Writer<Mapping> {
    /// Only a successfully fenced spare reaches this point. linkat cannot
    /// replace a file. A failed directory fence after linking is fatal.
    pub(crate) fn link(
        self,
        directory: &File,
        target: crate::directory::Target,
    ) -> io::Result<Option<Self>> {
        let name = CString::new(target.name())?;
        // SAFETY: both descriptors and both terminated names are live.
        let rc = unsafe {
            libc::linkat(
                self.storage.file.as_raw_fd(),
                c"".as_ptr(),
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::AT_EMPTY_PATH,
            )
        };
        if rc < 0 {
            // A filesystem or confinement policy may allow O_TMPFILE
            // without supporting publication. Try normal creation instead.
            return Ok(None);
        }
        #[cfg(feature = "crash-test")]
        crate::crash_point("link");
        directory.sync_all()?;
        Ok(Some(self))
    }
}
