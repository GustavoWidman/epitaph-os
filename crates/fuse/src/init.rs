//! `INIT`, in which the kernel and a server agree on a version and on what
//! both can do.

use abi::Errno;

use crate::{
    proto::{flags, InitIn, InitOut, Wire, MAJOR, MINOR},
    NAME_LOW_MAX, NAME_MAX, PAGE_SIZE,
};

/// The most pages one request carries.
pub const MAX_PAGES: u32 = 256;
/// The pages one request carries if the server names no number.
const DEFAULT_PAGES: u32 = 32;
const DEFAULT_BACKGROUND: u32 = 12;
const DEFAULT_CONGESTION: u32 = DEFAULT_BACKGROUND * 3 / 4;
/// The least time a server that wants its requests to expire gets for one,
/// in seconds.
const LEAST_TIMEOUT: u32 = 15;

/// What the kernel offers.
const OFFER: u64 = flags::ASYNC_READ
    | flags::POSIX_LOCKS
    | flags::ATOMIC_O_TRUNC
    | flags::EXPORT_SUPPORT
    | flags::BIG_WRITES
    | flags::DONT_MASK
    | flags::SPLICE_WRITE
    | flags::SPLICE_MOVE
    | flags::SPLICE_READ
    | flags::FLOCK_LOCKS
    | flags::HAS_IOCTL_DIR
    | flags::AUTO_INVAL_DATA
    | flags::DO_READDIRPLUS
    | flags::READDIRPLUS_AUTO
    | flags::ASYNC_DIO
    | flags::WRITEBACK_CACHE
    | flags::NO_OPEN_SUPPORT
    | flags::PARALLEL_DIROPS
    | flags::HANDLE_KILLPRIV
    | flags::POSIX_ACL
    | flags::ABORT_ERROR
    | flags::MAX_PAGES
    | flags::CACHE_SYMLINKS
    | flags::NO_OPENDIR_SUPPORT
    | flags::EXPLICIT_INVAL_DATA
    | flags::HANDLE_KILLPRIV_V2
    | flags::SETXATTR_EXT
    | flags::INIT_EXT
    | flags::CREATE_SUPP_GROUP
    | flags::HAS_EXPIRE_ONLY
    | flags::DIRECT_IO_ALLOW_MMAP
    | flags::NO_EXPORT_SUPPORT
    | flags::HAS_RESEND
    | flags::REQUEST_TIMEOUT;

/// What the kernel says first. `readahead` is in bytes.
pub fn offer(readahead: u32) -> InitIn {
    InitIn {
        major: MAJOR,
        minor: MINOR,
        max_readahead: readahead,
        flags: OFFER as u32,
        flags2: (OFFER >> 32) as u32,
        unused: [0; 11],
    }
}

/// The bounds that a server without rights over the machine has to keep to.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub max_background: u32,
    pub congestion_threshold: u32,
}

impl Limits {
    /// The bounds of a machine with `memory` bytes of memory.
    pub fn of(memory: u64) -> Limits {
        let most = ((memory >> 13) / 392).clamp(1, (1 << 16) - 1) as u32;
        Limits {
            max_background: most,
            congestion_threshold: most,
        }
    }
}

/// What the two sides agreed on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Session {
    pub minor: u32,
    /// Of [`flags`], those that both sides have.
    pub flags: u64,
    /// In bytes.
    pub readahead: u32,
    pub max_write: u32,
    pub max_pages: u32,
    pub max_background: u32,
    pub congestion_threshold: u32,
    /// The steps that times of files go in, in nanoseconds.
    pub time_step: u32,
    /// The seconds after which a request without an answer ends the
    /// connection, zero for never.
    pub timeout: u32,
}

impl Default for Session {
    /// What holds until the server has answered.
    fn default() -> Session {
        Session {
            minor: MINOR,
            flags: 0,
            readahead: 0,
            max_write: 0,
            max_pages: DEFAULT_PAGES,
            max_background: DEFAULT_BACKGROUND,
            congestion_threshold: DEFAULT_CONGESTION,
            time_step: 1,
            timeout: 0,
        }
    }
}

impl Session {
    /// The least and the most bytes that an answer to `INIT` may have: the
    /// answers of old versions are shorter.
    pub const ANSWER: (usize, usize) = (0, InitOut::SIZE);

    /// What the server's answer makes of the offer. `limits` are those the
    /// server has to keep to, if any, and `read_limit` is what the mount
    /// options say of the size of a read.
    ///
    /// Fails with `EPROTO` for a server that speaks another protocol.
    pub fn agree(
        answer: &[u8],
        readahead: u32,
        read_limit: u32,
        limits: Option<Limits>,
    ) -> Result<Session, Errno> {
        let mut whole = [0; InitOut::SIZE];
        let len = answer.len().min(whole.len());
        whole[..len].copy_from_slice(&answer[..len]);
        let out = InitOut::read(&whole).ok_or(Errno::EPROTO)?;
        if out.major != MAJOR {
            return Err(Errno::EPROTO);
        }
        let mut session = Session {
            minor: out.minor.min(MINOR),
            ..Session::default()
        };
        if out.minor >= 13 {
            session.limit_background(&out, limits);
        }
        if out.minor >= 6 {
            session.take_flags(&out);
            session.readahead = readahead.min(whole_pages(out.max_readahead));
        } else {
            session.readahead = readahead.min(whole_pages(read_limit));
        }
        let max_write = if out.minor < 5 { 0 } else { out.max_write };
        session.max_write = max_write.max(PAGE_SIZE as u32);
        if session.has(flags::ALLOW_IDMAP) {
            return Err(Errno::EPROTO);
        }
        Ok(session)
    }

    fn limit_background(&mut self, out: &InitOut, limits: Option<Limits>) {
        let (background, congestion) = (out.max_background, out.congestion_threshold);
        if background != 0 {
            let most = limits.map_or(u32::MAX, |limits| limits.max_background);
            self.max_background = u32::from(background).min(most);
        }
        if congestion != 0 {
            let most = limits.map_or(u32::MAX, |limits| limits.congestion_threshold);
            self.congestion_threshold = u32::from(congestion).min(most);
        }
    }

    fn take_flags(&mut self, out: &InitOut) {
        let mut given = u64::from(out.flags);
        if given & flags::INIT_EXT != 0 {
            given |= u64::from(out.flags2) << 32;
        }
        // An id-mapped mount is not on offer, and a server that asks for one
        // anyway relies on ids it would not get.
        self.flags = given & (OFFER | flags::ALLOW_IDMAP);
        if out.minor < 17 && self.has(flags::POSIX_LOCKS) {
            self.flags |= flags::FLOCK_LOCKS;
        }
        if out.minor < 9 {
            self.flags &= !flags::EXPORT_SUPPORT;
        }
        if self.has(flags::AUTO_INVAL_DATA) {
            self.flags &= !flags::EXPLICIT_INVAL_DATA;
        }
        if self.has(flags::MAX_PAGES) {
            self.max_pages = u32::from(out.max_pages).clamp(1, MAX_PAGES);
        }
        if (1..=1_000_000_000).contains(&out.time_gran) {
            self.time_step = out.time_gran;
        }
        if self.has(flags::REQUEST_TIMEOUT) && out.request_timeout != 0 {
            self.timeout = u32::from(out.request_timeout).max(LEAST_TIMEOUT);
        }
    }

    pub fn has(&self, flag: u64) -> bool {
        self.flags & flag != 0
    }

    pub fn name_max(&self) -> usize {
        if self.has(flags::MAX_PAGES) && self.max_pages > 1 {
            NAME_MAX
        } else {
            NAME_LOW_MAX
        }
    }

    /// The most bytes one request carries.
    pub fn max_payload(&self) -> usize {
        self.max_pages as usize * PAGE_SIZE
    }

    /// The most bytes one `WRITE` carries. A server that does not take big
    /// writes gets a page at a time.
    pub fn write_limit(&self) -> usize {
        if self.has(flags::BIG_WRITES) {
            self.max_payload().min(self.max_write as usize)
        } else {
            PAGE_SIZE
        }
    }
}

fn whole_pages(bytes: u32) -> u32 {
    bytes / PAGE_SIZE as u32 * PAGE_SIZE as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::noise::Noise;

    const AHEAD: u32 = 128 << 10;

    fn agree(out: InitOut) -> Result<Session, Errno> {
        Session::agree(&out.to_bytes(), AHEAD, u32::MAX, None)
    }

    #[test]
    fn a_recent_server() {
        let session = agree(InitOut {
            major: 7,
            minor: 40,
            max_readahead: 1 << 20,
            flags: (flags::MAX_PAGES | flags::BIG_WRITES | flags::INIT_EXT) as u32,
            flags2: (flags::HAS_RESEND >> 32) as u32,
            max_write: 1 << 20,
            max_pages: 256,
            time_gran: 100,
            max_background: 64,
            ..InitOut::default()
        })
        .unwrap();
        assert_eq!((session.minor, session.readahead), (40, AHEAD));
        assert!(session.has(flags::HAS_RESEND));
        assert_eq!((session.write_limit(), session.name_max()), (1 << 20, 4095));
        assert_eq!(session.max_background, 64);
        assert_eq!(session.congestion_threshold, 9);
        assert_eq!(session.time_step, 100);
    }

    #[test]
    fn the_short_answers_of_old_servers() {
        // 7.2 answers with the two versions alone, 7.12 with 24 bytes.
        let old = [7u32, 2].map(u32::to_ne_bytes).concat();
        let session = Session::agree(&old, AHEAD, 8192, None).unwrap();
        assert_eq!((session.minor, session.max_write), (2, 4096));
        assert_eq!((session.flags, session.readahead), (0, 8192));

        let out = InitOut {
            major: 7,
            minor: 12,
            max_readahead: 65536,
            flags: (flags::POSIX_LOCKS | flags::BIG_WRITES) as u32,
            max_background: 5,
            max_write: 65536,
            ..InitOut::default()
        };
        let session = Session::agree(&out.to_bytes()[..24], AHEAD, u32::MAX, None).unwrap();
        assert_eq!((session.max_write, session.readahead), (65536, 65536));
        assert_eq!(session.max_background, 12, "a field newer than 7.12");
        assert!(session.has(flags::FLOCK_LOCKS));
        assert_eq!(session.name_max(), 1024);
    }

    #[test]
    fn refuses_other_protocols() {
        for major in [0, 6, 8] {
            let out = InitOut {
                major,
                ..InitOut::default()
            };
            assert_eq!(agree(out), Err(Errno::EPROTO));
        }
        assert_eq!(Session::agree(&[], 0, 0, None), Err(Errno::EPROTO));
        let idmapped = InitOut {
            major: 7,
            minor: 45,
            flags: flags::INIT_EXT as u32,
            flags2: (flags::ALLOW_IDMAP >> 32) as u32,
            ..InitOut::default()
        };
        assert_eq!(agree(idmapped), Err(Errno::EPROTO));
    }

    #[test]
    fn a_server_without_rights_keeps_to_the_limits() {
        let out = InitOut {
            major: 7,
            minor: 31,
            max_background: u16::MAX,
            congestion_threshold: u16::MAX,
            ..InitOut::default()
        };
        let limits = Limits::of(1 << 30);
        let session = Session::agree(&out.to_bytes(), 0, 0, Some(limits)).unwrap();
        assert_eq!(session.max_background, 334);
        assert_eq!(session.congestion_threshold, 334);
        assert_eq!(agree(out).unwrap().max_background, 65535);
    }

    #[test]
    fn noise_gives_sane_sessions() {
        let mut noise = Noise::new(2);
        for _ in 0..300_000 {
            let mut bytes = noise.bytes(80);
            if noise.below(4) != 0 && bytes.len() >= 4 {
                bytes[..4].copy_from_slice(&MAJOR.to_ne_bytes());
            }
            let Ok(session) = Session::agree(&bytes, AHEAD, u32::MAX, None) else {
                continue;
            };
            assert!(session.minor <= MINOR);
            assert!((1..=MAX_PAGES).contains(&session.max_pages));
            assert!((4096..=1 << 20).contains(&session.write_limit()));
            assert!(session.readahead <= AHEAD);
            assert!(session.max_background > 0);
            assert_eq!(session.flags & !OFFER, 0);
        }
    }
}
