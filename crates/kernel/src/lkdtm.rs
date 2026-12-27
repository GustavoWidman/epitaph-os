//! `/sys/kernel/debug/provoke-crash/DIRECT`: has the kernel fail in the way
//! whose name is written to it, with the interface and the names of Linux's
//! LKDTM. It shows whether a machine comes back from such a failure. Each write
//! asks whether its caller administers the whole system, as a container can be
//! given the file by a bind mount or an open descriptor.
//!
//! One write takes one CPU. A machine that answers nothing more takes a write
//! from every CPU.

use alloc::{string::String, sync::Arc};
use core::hint::spin_loop;

use abi::Errno;
use cred::Capability;
use vfs::{Dev, DirEntry, FileType, Inode, Metadata, Result, SetAttr, WriteAt};

use crate::{
    arch::{Arch, Cpu, CurrentArch},
    fs::attributes::Attributes,
    kprintln, process,
    sync::IrqSpinLock,
};

pub(crate) const NAME: &[u8] = b"provoke-crash";
const DIRECT: &[u8] = b"DIRECT";
pub(crate) const INO: u64 = 3;
const DIRECT_INO: u64 = 4;

const TYPES: [(&str, fn() -> !); 4] = [
    ("PANIC", || panic!("dumptest")),
    ("SOFTLOCKUP", soft_lockup),
    ("HARDLOCKUP", hard_lockup),
    ("SPINLOCKUP", spin_lockup),
];

/// Never leaves the CPU to another task. Interrupts still come.
fn soft_lockup() -> ! {
    loop {
        spin_loop();
    }
}

/// Neither tasks nor interrupts get the CPU, and nothing in the loop looks at
/// the time. If every CPU does this, only a reset from outside helps.
fn hard_lockup() -> ! {
    CurrentArch::cpu().disable_interrupts();
    loop {
        spin_loop();
    }
}

/// Waits with interrupts masked for a lock that nobody lets go of. On Linux the
/// first write takes the lock and returns. Here the first waits as well.
fn spin_lockup() -> ! {
    static LOCK: IrqSpinLock<()> = IrqSpinLock::new(());
    let _held = LOCK.lock();
    drop(LOCK.lock());
    unreachable!("nobody lets go of the lock")
}

pub(crate) struct Directory {
    own: Attributes,
    direct: Arc<Direct>,
}

impl Default for Directory {
    fn default() -> Self {
        Self {
            own: Attributes::new(0o755, 0, 0),
            direct: Arc::new(Direct(Attributes::new(0o644, 0, 0))),
        }
    }
}

impl Directory {
    /// Whether nobody changed who may do what with it and its file.
    pub fn is_new(&self) -> bool {
        self.own.are_new(0o755, 0, 0) && self.direct.0.are_new(0o644, 0, 0)
    }
}

impl Inode for Directory {
    fn metadata(&self) -> Metadata {
        self.own.metadata(INO, FileType::Directory, Dev::new(0, 0))
    }

    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.own.set(attr)
    }

    fn lookup(&self, name: &[u8]) -> Result<Arc<dyn Inode>> {
        match name {
            DIRECT => Ok(self.direct.clone()),
            _ => Err(Errno::ENOENT),
        }
    }

    fn readdir(&self, pos: u64, emit: &mut dyn FnMut(DirEntry<'_>) -> bool) -> Result<()> {
        if pos == 0 {
            emit(DirEntry {
                ino: DIRECT_INO,
                file_type: Some(FileType::Regular),
                name: DIRECT,
                next: 1,
            });
        }
        Ok(())
    }
}

struct Direct(Attributes);

impl Inode for Direct {
    fn metadata(&self) -> Metadata {
        self.0
            .metadata(DIRECT_INO, FileType::Regular, Dev::new(0, 0))
    }

    /// The truncation of a shell's `>` changes nothing.
    fn setattr(&self, attr: &SetAttr) -> Result<()> {
        self.0.set(&SetAttr {
            size: None,
            ..*attr
        })
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let mut text = String::from("Available crash types:\n");
        for (name, _) in TYPES {
            text.push_str(name);
            text.push('\n');
        }
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|offset| text.as_bytes().get(offset..))
            .unwrap_or_default();
        let len = rest.len().min(buf.len());
        buf[..len].copy_from_slice(&rest[..len]);
        Ok(len)
    }

    fn write_at(&self, _: WriteAt, buf: &[u8]) -> Result<(usize, u64)> {
        process::require(Capability::SysAdmin)?;
        let (name, fail) = TYPES
            .into_iter()
            .find(|(name, _)| name.as_bytes() == buf.trim_ascii())
            .ok_or(Errno::EINVAL)?;
        kprintln!("lkdtm: Performing direct entry {name}");
        fail()
    }
}
