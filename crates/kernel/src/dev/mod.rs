//! Character devices and the `SpecialFiles` provider that opens them.

pub(crate) mod mem;
pub(crate) mod random;
pub(crate) mod rtc;

use alloc::sync::Arc;

use abi::OpenFlags;
use spin::Once;
use vfs::{AccessMode, Dev, DeviceUse, Errno, FileOps, FileType, Path, SpecialFiles};

use crate::{
    cgroup,
    fs::fuse,
    log::kmsg::Kmsg,
    mm::PAGE_SIZE,
    netdev::tun::TunFile,
    process::signal,
    sched,
    terminal::{console, hvc, job, pty, vt, TerminalFile},
};

/// A device node devfs creates, with the directory its name has, if it has
/// one.
pub struct Node {
    pub name: &'static [u8],
    pub dev: Dev,
    pub perm: u32,
    /// What `/sys/class` has it under.
    pub class: &'static str,
}

impl Node {
    /// What `/sys` and `/proc/misc` call its device: the last part of its
    /// name, but for the control device of the device mapper.
    pub(crate) fn device(&self) -> &'static str {
        if self.dev == crate::block::mapper::CONTROL {
            return "device-mapper";
        }
        let name = self.name.rsplit(|&byte| byte == b'/').next();
        core::str::from_utf8(name.unwrap_or(self.name)).unwrap_or_default()
    }
}

pub(crate) const USB_MAJOR: u32 = 189;
const INPUT_MAJOR: u32 = 13;

const NULL: Dev = Dev::new(1, 3);
const ZERO: Dev = Dev::new(1, 5);
const FULL: Dev = Dev::new(1, 7);
const RANDOM: Dev = Dev::new(1, 8);
const URANDOM: Dev = Dev::new(1, 9);
const KMSG: Dev = Dev::new(1, 11);
const TTY: Dev = Dev::new(5, 0);
const TUN: Dev = Dev::new(10, 200);
const AUTOFS: Dev = Dev::new(10, 235);

/// Whether `file` is `/dev/zero`, whatever its name.
pub fn is_zero(file: &Path) -> bool {
    file.file_type() == FileType::CharDevice && file.metadata().rdev == ZERO
}

static NODES: [Node; 14] = [
    Node {
        name: b"autofs",
        dev: AUTOFS,
        perm: 0o644,
        class: "misc",
    },
    Node {
        name: b"loop-control",
        dev: crate::block::loop_device::CONTROL,
        perm: 0o600,
        class: "misc",
    },
    Node {
        name: b"mapper/control",
        dev: crate::block::mapper::CONTROL,
        perm: 0o600,
        class: "misc",
    },
    Node {
        name: b"console",
        dev: console::DEV,
        perm: 0o600,
        class: "tty",
    },
    Node {
        name: b"tty",
        dev: TTY,
        perm: 0o666,
        class: "tty",
    },
    Node {
        name: b"ptmx",
        dev: pty::PTMX,
        perm: 0o666,
        class: "tty",
    },
    Node {
        name: b"null",
        dev: NULL,
        perm: 0o666,
        class: "mem",
    },
    Node {
        name: b"zero",
        dev: ZERO,
        perm: 0o666,
        class: "mem",
    },
    Node {
        name: b"full",
        dev: FULL,
        perm: 0o666,
        class: "mem",
    },
    Node {
        name: b"random",
        dev: RANDOM,
        perm: 0o666,
        class: "mem",
    },
    Node {
        name: b"urandom",
        dev: URANDOM,
        perm: 0o666,
        class: "mem",
    },
    Node {
        name: b"kmsg",
        dev: KMSG,
        perm: 0o644,
        class: "mem",
    },
    Node {
        name: b"net/tun",
        dev: TUN,
        perm: 0o666,
        class: "misc",
    },
    Node {
        name: b"fuse",
        dev: fuse::DEV,
        perm: 0o666,
        class: "misc",
    },
];

/// The nodes of the devices that are there on every machine, and that of the
/// serial port, if there is one.
pub fn nodes() -> impl Iterator<Item = &'static Node> {
    static SERIAL: Once<Option<Node>> = Once::new();
    let serial = SERIAL.call_once(|| {
        Some(Node {
            name: console::names()?.terminal.as_bytes(),
            dev: console::serial()?,
            perm: 0o600,
            class: "tty",
        })
    });
    NODES.iter().chain(serial)
}

/// Calls `piece` with sizes of at most a page that make up `len`, until it
/// does less than it was asked, or a signal comes in. Returns what it did in
/// all, and its error if that is nothing.
pub(crate) fn in_pieces(
    len: usize,
    mut piece: impl FnMut(usize) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    let mut done = 0;
    while done < len {
        let size = (len - done).min(PAGE_SIZE);
        match piece(size) {
            Ok(took) => {
                done += took;
                if took < size {
                    break;
                }
            }
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
        sched::reschedule_if_needed();
        if signal::pending() {
            return Ok(signal::cut_short(done));
        }
    }
    Ok(done)
}

pub struct Devices;

/// A device that keeps nothing for those who open it.
fn of_nobody(rdev: Dev) -> Option<Arc<dyn FileOps>> {
    Some(match rdev {
        NULL => Arc::new(mem::Null),
        ZERO | FULL => Arc::new(mem::Zero { full: rdev == FULL }),
        RANDOM | URANDOM => Arc::new(random::Random {
            waits: rdev == RANDOM,
        }),
        _ => return None,
    })
}

/// What a file with these `flags` had open under the last kernel, if that is a
/// device that is no other one here. Who only writes to `/dev/kmsg` has no place
/// in the log.
pub fn opened_before(rdev: Dev, flags: OpenFlags) -> Option<Arc<dyn FileOps>> {
    let writes_only = flags & OpenFlags::O_ACCMODE == OpenFlags::O_WRONLY;
    match rdev {
        KMSG if writes_only => Some(Arc::new(Kmsg::opened())),
        rdev => of_nobody(rdev),
    }
}

impl SpecialFiles for Devices {
    fn nameless(&self, file: &vfs::OpenFile) -> Option<Path> {
        crate::fs::nameless::location(file)
    }

    fn open_char_device(
        &self,
        node: &Path,
        rdev: Dev,
        flags: OpenFlags,
    ) -> vfs::Result<Arc<dyn FileOps>> {
        if let Some(ops) = of_nobody(rdev) {
            return Ok(ops);
        }
        Ok(match rdev {
            crate::block::loop_device::CONTROL => Arc::new(crate::block::loop_device::Control),
            crate::block::mapper::CONTROL => Arc::new(crate::block::mapper::Control),
            AUTOFS => Arc::new(crate::fs::autofs::Control),
            KMSG => Arc::new(Kmsg::open(AccessMode::from_flags(flags)?)?),
            TTY => {
                let terminal = job::controlling().ok_or(Errno::ENXIO)?;
                Arc::new(TerminalFile::open(terminal, flags, true)?)
            }
            TUN => Arc::new(TunFile::open()),
            fuse::DEV => Arc::new(fuse::Device::open()),
            #[cfg(all(feature = "kcov", target_arch = "x86_64"))]
            crate::kcov::DEV => Arc::new(crate::kcov::Kcov::default()),
            rtc::DEV => Arc::new(rtc::open()?),
            console::DEV => Arc::new(console::open()),
            dev if console::serial() == Some(dev) => Arc::new(console::open_serial(flags)?),
            hvc::DEV => Arc::new(hvc::open(flags)?),
            Dev {
                major: 4,
                minor: minor @ 0..=63,
            } => Arc::new(vt::open(minor, flags)?),
            Dev { major: 7, minor } => vt::vcs::open(minor)?,
            pty::PTMX => Arc::new(pty::open_master(node)?),
            Dev {
                major: pty::MAJOR, ..
            } => Arc::new(pty::open_terminal(node, flags)?),
            Dev {
                major: USB_MAJOR | INPUT_MAJOR,
                ..
            } => {
                let entry = crate::device::character(rdev).ok_or(Errno::ENODEV)?;
                return match &entry.what {
                    crate::device::What::Usb(node) => Ok(node.open()),
                    crate::device::What::Input(input) => input.open(),
                    _ => Err(Errno::ENODEV),
                };
            }
            _ => return Err(Errno::ENXIO),
        })
    }

    fn open_block_device(&self, rdev: Dev, flags: OpenFlags) -> vfs::Result<Arc<dyn FileOps>> {
        let device = crate::block::device(rdev).ok_or(Errno::ENXIO)?;
        Ok(Arc::new(crate::block::BlockFile::open(
            device,
            flags.contains(OpenFlags::O_EXCL),
        )?))
    }

    fn permit_device(&self, kind: FileType, rdev: Dev, what: DeviceUse) -> vfs::Result<()> {
        cgroup::permit_device(kind, rdev, what)
    }

    fn open_fifo(&self, fifo: &Path, flags: OpenFlags) -> vfs::Result<Arc<dyn FileOps>> {
        crate::pipe::open_fifo(fifo, flags)
    }
}
