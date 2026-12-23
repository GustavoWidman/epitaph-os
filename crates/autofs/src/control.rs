//! The calls on `/dev/autofs`: `ioctl` with a `struct autofs_dev_ioctl`,
//! which a path may follow.

use abi::Errno;

/// `AUTOFS_IOCTL`, the type of all these calls.
pub const TYPE: u32 = 0x93;
/// The bytes of `struct autofs_dev_ioctl` without a path.
pub const SIZE: usize = 24;
/// The most bytes of the path behind it, with the zero at its end.
pub const PATH_MAX: usize = 4096;

/// `AUTOFS_DEV_IOCTL_VERSION_MAJOR` and `..._MINOR`.
const VERSION: [u32; 2] = [1, 1];

/// Which call it is, by its `AUTOFS_DEV_IOCTL_*_CMD`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Version = 0x71,
    ProtocolVersion,
    ProtocolSubversion,
    /// Opens the autofs with a device number that is at a path.
    OpenMount,
    CloseMount,
    /// Answers a request with success.
    Ready,
    /// Answers one with an error.
    Fail,
    /// Gives an autofs without a daemon a new one.
    SetPipe,
    /// Lets an autofs go on without a daemon.
    Catatonic,
    /// Sets after how many seconds a mount is idle, and gives what it was.
    Timeout,
    /// Tells who made the kernel ask for the mount.
    Requester,
    /// Has the daemon unmount what is idle, and waits for its answer.
    Expire,
    /// Tells whether nobody uses the autofs.
    AskUnmount,
    IsMountPoint,
}

impl Command {
    const ALL: [Command; 14] = [
        Command::Version,
        Command::ProtocolVersion,
        Command::ProtocolSubversion,
        Command::OpenMount,
        Command::CloseMount,
        Command::Ready,
        Command::Fail,
        Command::SetPipe,
        Command::Catatonic,
        Command::Timeout,
        Command::Requester,
        Command::Expire,
        Command::AskUnmount,
        Command::IsMountPoint,
    ];

    /// The call with the number `ioctl`. As on Linux, only its type and its
    /// number in that count. `ENOTTY` for none.
    pub fn of(ioctl: u32) -> Result<Command, Errno> {
        let number = ioctl & 0xff;
        let command = Command::ALL.into_iter().find(|it| *it as u32 == number);
        command
            .filter(|_| ioctl >> 8 & 0xff == TYPE)
            .ok_or(Errno::ENOTTY)
    }

    /// The number of the call for `ioctl`, as `_IOWR` makes it.
    pub const fn number(self) -> u32 {
        const READS_AND_WRITES: u32 = 3 << 30;
        READS_AND_WRITES | (SIZE as u32) << 16 | TYPE << 8 | self as u32
    }

    /// Whether everybody may make the call.
    pub fn is_harmless(self) -> bool {
        matches!(self, Command::Version | Command::IsMountPoint)
    }

    fn needs_path(self) -> bool {
        matches!(
            self,
            Command::OpenMount | Command::Requester | Command::IsMountPoint
        )
    }
}

/// `struct autofs_dev_ioctl`, without its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Control {
    version: [u32; 2],
    /// Of all that was passed, with the path.
    size: u32,
    /// A descriptor of the autofs that the call is about.
    pub fd: i32,
    /// What the call takes and gives, by its command.
    argument: [u8; 8],
}

impl Control {
    /// For a call about the autofs behind `fd`, which `path_len` bytes of a
    /// path follow, with the zero at its end.
    pub fn new(fd: i32, path_len: usize) -> Control {
        Control {
            version: VERSION,
            size: (SIZE + path_len) as u32,
            fd,
            argument: [0; 8],
        }
    }

    pub fn decode(bytes: &[u8; SIZE]) -> Control {
        let word = |at: usize| {
            let bytes = bytes[at..at + 4].try_into();
            u32::from_ne_bytes(bytes.expect("four bytes"))
        };
        Control {
            version: [word(0), word(4)],
            size: word(8),
            fd: word(12) as i32,
            argument: bytes[16..].try_into().expect("eight bytes"),
        }
    }

    pub fn encode(&self) -> [u8; SIZE] {
        let mut bytes = [0; SIZE];
        bytes[..4].copy_from_slice(&self.version[0].to_ne_bytes());
        bytes[4..8].copy_from_slice(&self.version[1].to_ne_bytes());
        bytes[8..12].copy_from_slice(&self.size.to_ne_bytes());
        bytes[12..16].copy_from_slice(&self.fd.to_ne_bytes());
        bytes[16..].copy_from_slice(&self.argument);
        bytes
    }

    /// How many bytes follow for the path. `EINVAL` or `ENAMETOOLONG` for a
    /// size that cannot be.
    pub fn path_len(&self) -> Result<usize, Errno> {
        let len = (self.size as usize)
            .checked_sub(SIZE)
            .ok_or(Errno::EINVAL)?;
        match len > PATH_MAX {
            true => Err(Errno::ENAMETOOLONG),
            false => Ok(len),
        }
    }

    /// Checks the version and the path, whose bytes are `path`, and returns
    /// that without its zero. From here on the version is the kernel's.
    pub fn check<'a>(&mut self, command: Command, path: &'a [u8]) -> Result<&'a [u8], Errno> {
        let [major, minor] = core::mem::replace(&mut self.version, VERSION);
        if major != VERSION[0] || minor > VERSION[1] {
            return Err(Errno::EINVAL);
        }
        let Some((zero, path)) = path.split_last() else {
            return match command.needs_path() {
                true => Err(Errno::EINVAL),
                false => Ok(path),
            };
        };
        if *zero != 0 {
            return Err(Errno::EINVAL);
        }
        let path = path.split(|&byte| byte == 0).next().unwrap_or_default();
        // The timeout of a single directory of an indirect autofs is set by
        // the name of that.
        match path.contains(&b'/') != (command == Command::Timeout) {
            true => Ok(path),
            false => Err(Errno::EINVAL),
        }
    }

    /// The first or second number of the argument.
    pub fn word(&self, at: usize) -> u32 {
        let bytes = self.argument[4 * at..][..4].try_into();
        u32::from_ne_bytes(bytes.expect("four bytes"))
    }

    pub fn set_words(&mut self, words: [u32; 2]) {
        for (at, word) in self.argument.as_chunks_mut().0.iter_mut().zip(words) {
            *at = word.to_ne_bytes();
        }
    }

    pub fn set_word(&mut self, word: u32) {
        self.argument[..4].copy_from_slice(&word.to_ne_bytes());
    }

    /// The whole argument as one number.
    pub fn number(&self) -> u64 {
        u64::from_ne_bytes(self.argument)
    }

    pub fn set_number(&mut self, number: u64) {
        self.argument = number.to_ne_bytes();
    }

    /// The error of a [`Command::Fail`]. What is no error is `ENOENT`.
    pub fn failure(&self) -> Errno {
        let number = 0u32.wrapping_sub(self.word(1));
        let known = Errno::ALL.into_iter().find(|err| *err as u32 == number);
        known.unwrap_or(Errno::ENOENT)
    }
}
