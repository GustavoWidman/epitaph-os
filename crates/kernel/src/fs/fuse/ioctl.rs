//! `ioctl` on servers' files. The number of a request says how many bytes go
//! to the server and come back; no server reaches other memory of the caller.

use ::fuse::{
    answer,
    proto::{IoctlIn, IOCTL_DIR},
    request::Request,
};
use abi::{Errno, Ioctl};
use alloc::vec::Vec;
use vfs::{Inode, PAGE_SIZE};

use super::{connection::Body, open::View};
use crate::{mm::asked, process, uaccess};

type Result<T> = core::result::Result<T, Errno>;

/// The first protocol with `ioctl` on directories.
const DIR_MINOR: u32 = 18;

const FS_IOC_ENABLE_VERITY: u32 = 0x4080_6685;
const FS_IOC_MEASURE_VERITY: u32 = 0xc004_6686;
/// How much of a salt or a signature a server is given.
const VERITY_MOST: u32 = 256 * PAGE_SIZE as u32;

/// How many bytes a request takes and brings.
struct Sizes {
    input: usize,
    output: usize,
}

impl Sizes {
    /// What the number of a request says of it.
    fn of(cmd: u32) -> Sizes {
        let size = match Ioctl(cmd) {
            // Their numbers were made with the size of another type.
            Ioctl::FS_IOC_GETFLAGS | Ioctl::FS_IOC_SETFLAGS => size_of::<u32>(),
            _ => (cmd >> 16 & 0x3fff) as usize,
        };
        let (writes, reads) = (cmd >> 30 & 1 != 0, cmd >> 31 != 0);
        Sizes {
            input: if writes { size } else { 0 },
            output: if reads { size } else { 0 },
        }
    }
}

/// Reads the salt and the signature that the `struct fsverity_enable_arg` in
/// `input` points to, which follow it.
fn read_verity(input: &mut Vec<u8>) -> Result<()> {
    let word = |at: usize| u32::from_ne_bytes([0, 1, 2, 3].map(|i| input[at + i]));
    let pointer = |at: usize| u64::from(word(at)) | u64::from(word(at + 4)) << 32;

    // `salt_size` and `salt_ptr`, `sig_size` and `sig_ptr`.
    let parts = [(word(12), pointer(16)), (word(24), pointer(32))];
    if parts.iter().any(|&(len, _)| len > VERITY_MOST) {
        return Err(Errno::ENOMEM);
    }
    for (len, at) in parts {
        if len > 0 {
            let part = uaccess::read_vec(at, len as usize)?;
            asked::grow(input, part.len())?;
            input.extend(part);
        }
    }
    Ok(())
}

impl View {
    pub fn control(&self, cmd: u32, arg: u64) -> Result<u64> {
        let node = &self.node;
        let connection = &node.connection;
        let session = connection.session()?;
        if node.is_dir() && session.minor < DIR_MINOR {
            return Err(Errno::ENOTTY);
        }
        if !connection.allows_caller() {
            return Err(Errno::EACCES);
        }
        node.check()?;
        if Ioctl(cmd) == Ioctl::FS_IOC_SETFLAGS && !node.metadata().owned_by(&process::cred()) {
            return Err(Errno::EPERM);
        }
        let mut sizes = Sizes::of(cmd);
        if cmd == FS_IOC_MEASURE_VERITY {
            // The caller says how long a digest it has room for, after the
            // algorithm.
            let digest: u16 = uaccess::read(arg.wrapping_add(2))?;
            sizes = Sizes {
                input: 4 + usize::from(digest),
                output: 4 + usize::from(digest),
            };
        }
        let mut input = match sizes.input {
            0 => Vec::new(),
            size => uaccess::read_vec(arg, size)?,
        };
        if cmd == FS_IOC_ENABLE_VERITY {
            read_verity(&mut input)?;
        }
        let most = session.max_pages as usize * PAGE_SIZE;
        if input.len().max(sizes.output).max(PAGE_SIZE) > most {
            return Err(Errno::ENOMEM);
        }
        let request = Request::ioctl(
            node.id,
            IoctlIn {
                fh: self.handle(),
                flags: if node.is_dir() { IOCTL_DIR } else { 0 },
                cmd,
                arg,
                in_size: input.len() as u32,
                out_size: sizes.output as u32,
            },
        );
        let body = Body::copy(&input)?;
        drop(input);
        let answer = connection.ask_with(request, body, None);
        // `ENOSYS` is for a system call that is not there.
        let known = |err| match err {
            Errno::ENOSYS => Errno::ENOTTY,
            err => err,
        };
        let answer = answer.map_err(known)?;
        let (result, output) = answer::ioctl(&answer, sizes.output)?;
        if !output.is_empty() {
            uaccess::copy_to_user(arg, output)?;
        }
        result.map(u64::from).map_err(known)
    }
}
