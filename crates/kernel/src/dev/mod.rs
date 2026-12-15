//! Character devices and the `SpecialFiles` provider that opens them.

pub mod console;
pub(crate) mod mem;

use alloc::sync::Arc;

use abi::OpenFlags;
use vfs::{Dev, Errno, FileOps, Path, SpecialFiles};

/// A device node devfs creates.
pub struct Node {
    pub name: &'static [u8],
    pub dev: Dev,
    pub perm: u32,
}

const NULL: Dev = Dev::new(1, 3);
const ZERO: Dev = Dev::new(1, 5);
const RANDOM: Dev = Dev::new(1, 8);
const URANDOM: Dev = Dev::new(1, 9);
const TTY: Dev = Dev::new(5, 0);
const CONSOLE: Dev = Dev::new(5, 1);

pub const NODES: [Node; 6] = [
    Node {
        name: b"console",
        dev: CONSOLE,
        perm: 0o600,
    },
    Node {
        name: b"tty",
        dev: TTY,
        perm: 0o666,
    },
    Node {
        name: b"null",
        dev: NULL,
        perm: 0o666,
    },
    Node {
        name: b"zero",
        dev: ZERO,
        perm: 0o666,
    },
    Node {
        name: b"random",
        dev: RANDOM,
        perm: 0o666,
    },
    Node {
        name: b"urandom",
        dev: URANDOM,
        perm: 0o666,
    },
];

pub struct Devices;

impl SpecialFiles for Devices {
    fn open_char_device(
        &self,
        _node: &Path,
        rdev: Dev,
        _flags: OpenFlags,
    ) -> vfs::Result<Arc<dyn FileOps>> {
        Ok(match rdev {
            NULL => Arc::new(mem::Null),
            ZERO => Arc::new(mem::Zero),
            RANDOM | URANDOM => Arc::new(mem::Random),
            // The console is the only terminal, so it is every process's
            // controlling one.
            TTY | CONSOLE => Arc::new(console::ConsoleFile),
            _ => return Err(Errno::ENXIO),
        })
    }

    fn open_block_device(&self, rdev: Dev, _flags: OpenFlags) -> vfs::Result<Arc<dyn FileOps>> {
        let device = crate::block::device(rdev).ok_or(Errno::ENXIO)?;
        Ok(Arc::new(crate::block::BlockFile { device }))
    }

    fn open_fifo(&self, _fifo: &Path, _flags: OpenFlags) -> vfs::Result<Arc<dyn FileOps>> {
        Err(Errno::ENXIO)
    }
}
