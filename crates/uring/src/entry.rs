//! What a submission entry may say: the flags every operation knows, and
//! which fields of the entry each one has no use for, so that a program that
//! sets them learns that the kernel does not do what it meant.

use abi::{
    uring::{Op, Sqe, *},
    Errno,
};

pub const FLAGS: u8 = IOSQE_FIXED_FILE
    | IOSQE_IO_DRAIN
    | IOSQE_IO_LINK
    | IOSQE_IO_HARDLINK
    | IOSQE_ASYNC
    | IOSQE_BUFFER_SELECT
    | IOSQE_CQE_SKIP_SUCCESS;

/// The fields of an entry that operations use in their own ways.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fields(u8);

const OFF: Fields = Fields(1 << 0);
const ADDR: Fields = Fields(1 << 1);
const LEN: Fields = Fields(1 << 2);
const OP_FLAGS: Fields = Fields(1 << 3);
const BUF_INDEX: Fields = Fields(1 << 4);
const FILE_INDEX: Fields = Fields(1 << 5);
const ADDR3: Fields = Fields(1 << 6);
const PERSONALITY: Fields = Fields(1 << 7);

impl Fields {
    const NONE: Fields = Fields(0);

    const fn and(self, other: Fields) -> Fields {
        Fields(self.0 | other.0)
    }

    /// Which of them `sqe` sets.
    fn set(sqe: &Sqe) -> Fields {
        let set = [
            sqe.off != 0,
            sqe.addr != 0,
            sqe.len != 0,
            sqe.op_flags != 0,
            sqe.buf_index != 0,
            sqe.file_index != 0,
            sqe.addr3 != 0,
            sqe.personality != 0,
        ];
        let bits = set.iter().enumerate();
        Fields(bits.fold(0, |all, (bit, &set)| all | u8::from(set) << bit))
    }
}

/// What the kernel has to know of an operation before it looks at what the
/// entry says about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// What must be 0.
    unused: Fields,
    /// Whether `fd` is a file it works on, and not a directory to start from
    /// or something else.
    pub needs_file: bool,
    /// Whether it can take its buffer from a group.
    pub selects: bool,
    /// Whether `ioprio` means something.
    pub uses_priority: bool,
    /// Whether a ring that polls the disk takes it.
    pub polls_disk: bool,
}

impl Rules {
    const fn new(unused: Fields) -> Rules {
        Rules {
            unused,
            needs_file: false,
            selects: false,
            uses_priority: false,
            polls_disk: false,
        }
    }

    const fn file(self) -> Rules {
        Rules {
            needs_file: true,
            ..self
        }
    }

    const fn selects(self) -> Rules {
        Rules {
            selects: true,
            ..self
        }
    }

    const fn priority(self) -> Rules {
        Rules {
            uses_priority: true,
            ..self
        }
    }

    const fn polls_disk(self) -> Rules {
        Rules {
            polls_disk: true,
            ..self
        }
    }
}

/// The rules of `op`; `None` for one that this kernel does not have.
pub const fn rules(op: Op) -> Option<Rules> {
    const RW: Rules = Rules::new(Fields::NONE).file().priority().polls_disk();
    const EXTRA: Fields = BUF_INDEX.and(FILE_INDEX);
    Some(match op {
        Op::NOP | Op::NOP128 => Rules::new(Fields::NONE).polls_disk(),
        Op::READ | Op::READV => RW.selects(),
        Op::WRITE
        | Op::WRITEV
        | Op::READ_FIXED
        | Op::WRITE_FIXED
        | Op::READV_FIXED
        | Op::WRITEV_FIXED => RW,
        Op::READ_MULTISHOT => Rules::new(ADDR).file().selects(),
        Op::FSYNC | Op::SYNC_FILE_RANGE => Rules::new(ADDR.and(EXTRA)).file(),
        Op::FALLOCATE => Rules::new(OP_FLAGS.and(EXTRA)).file(),
        Op::FADVISE => Rules::new(EXTRA).file(),
        Op::MADVISE => Rules::new(EXTRA),
        Op::FTRUNCATE => Rules::new(ADDR.and(LEN).and(OP_FLAGS).and(EXTRA).and(ADDR3)).file(),
        Op::POLL_ADD => Rules::new(OFF.and(ADDR).and(BUF_INDEX)).file(),
        Op::POLL_REMOVE => Rules::new(EXTRA),
        Op::EPOLL_CTL => Rules::new(EXTRA),
        Op::EPOLL_WAIT => Rules::new(OFF.and(OP_FLAGS).and(EXTRA)).file(),
        Op::SEND => Rules::new(Fields::NONE).file().priority().selects(),
        Op::SENDMSG => Rules::new(Fields::NONE).file().priority(),
        Op::SEND_ZC | Op::SENDMSG_ZC => Rules::new(ADDR3).file().priority(),
        Op::RECV => Rules::new(OFF).file().priority().selects(),
        Op::RECVMSG => Rules::new(OFF.and(FILE_INDEX)).file().priority().selects(),
        Op::ACCEPT => Rules::new(LEN.and(BUF_INDEX)).file().priority(),
        Op::CONNECT | Op::BIND => Rules::new(LEN.and(OP_FLAGS).and(EXTRA)).file(),
        Op::LISTEN => Rules::new(ADDR.and(OFF).and(OP_FLAGS).and(EXTRA)).file(),
        Op::SHUTDOWN => Rules::new(OFF.and(ADDR).and(OP_FLAGS).and(EXTRA)).file(),
        Op::SOCKET => Rules::new(ADDR.and(OP_FLAGS).and(BUF_INDEX)),
        Op::TIMEOUT | Op::LINK_TIMEOUT => Rules::new(EXTRA.and(ADDR3)),
        Op::TIMEOUT_REMOVE => Rules::new(LEN.and(EXTRA).and(ADDR3)),
        Op::ASYNC_CANCEL => Rules::new(OFF.and(FILE_INDEX)),
        Op::OPENAT | Op::OPENAT2 => Rules::new(BUF_INDEX),
        Op::CLOSE => Rules::new(OFF.and(ADDR).and(LEN).and(OP_FLAGS).and(BUF_INDEX)),
        Op::FILES_UPDATE => Rules::new(OP_FLAGS.and(FILE_INDEX)).polls_disk(),
        Op::FIXED_FD_INSTALL => Rules::new(OFF.and(ADDR).and(LEN).and(EXTRA).and(ADDR3)).file(),
        Op::STATX => Rules::new(EXTRA),
        Op::SPLICE | Op::TEE => Rules::new(Fields::NONE).file(),
        Op::PROVIDE_BUFFERS => Rules::new(OP_FLAGS.and(FILE_INDEX)).polls_disk(),
        Op::REMOVE_BUFFERS => {
            Rules::new(OFF.and(ADDR).and(LEN).and(OP_FLAGS).and(FILE_INDEX)).polls_disk()
        }
        Op::RENAMEAT | Op::LINKAT => Rules::new(EXTRA),
        Op::UNLINKAT => Rules::new(OFF.and(LEN).and(EXTRA)),
        Op::MKDIRAT => Rules::new(OFF.and(OP_FLAGS).and(EXTRA)),
        Op::SYMLINKAT => Rules::new(LEN.and(OP_FLAGS).and(EXTRA)),
        Op::FSETXATTR | Op::FGETXATTR => Rules::new(Fields::NONE).file(),
        Op::SETXATTR | Op::GETXATTR => Rules::new(Fields::NONE),
        Op::MSG_RING => Rules::new(BUF_INDEX.and(PERSONALITY)).file().polls_disk(),
        Op::WAITID => Rules::new(ADDR.and(OP_FLAGS).and(BUF_INDEX).and(ADDR3)),
        Op::FUTEX_WAIT | Op::FUTEX_WAKE => Rules::new(LEN.and(OP_FLAGS).and(EXTRA)),
        Op::FUTEX_WAITV => Rules::new(OFF.and(OP_FLAGS).and(EXTRA).and(ADDR3)),
        Op::PIPE => Rules::new(OFF.and(ADDR3)),
        Op::URING_CMD => Rules::new(BUF_INDEX.and(LEN)).file(),
        Op::RECV_ZC | Op::URING_CMD128 => return None,
    })
}

/// Checks `sqe` as far as that takes no look at anything else, and returns
/// what its operation is and needs. `polls_disk` is whether the ring was made
/// with `IORING_SETUP_IOPOLL`.
pub fn check(sqe: &Sqe, polls_disk: bool) -> Result<(Op, Rules), Errno> {
    let op = Op::from_raw(sqe.opcode).ok_or(Errno::EINVAL)?;
    let rules = rules(op).ok_or(Errno::EINVAL)?;
    if sqe.flags & !FLAGS != 0 {
        return Err(Errno::EINVAL);
    }
    if sqe.flags & IOSQE_BUFFER_SELECT != 0 && !rules.selects {
        return Err(Errno::EOPNOTSUPP);
    }
    let useless = (sqe.ioprio != 0 && !rules.uses_priority) || (polls_disk && !rules.polls_disk);
    // The group to take a buffer from is in `buf_index`.
    let mut set = Fields::set(sqe).0 & rules.unused.0;
    if sqe.flags & IOSQE_BUFFER_SELECT != 0 {
        set &= !BUF_INDEX.0;
    }
    match useless || set != 0 {
        true => Err(Errno::EINVAL),
        false => Ok((op, rules)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::Pod;

    fn sqe(op: Op) -> Sqe {
        Sqe {
            opcode: op as u8,
            ..Sqe::zeroed()
        }
    }

    fn refused(sqe: Sqe) -> Option<Errno> {
        check(&sqe, false).err()
    }

    #[test]
    fn every_operation_is_known_or_refused() {
        for &(name, op) in Op::ALL {
            let taken = check(&sqe(op), false).is_ok();
            assert_eq!(taken, rules(op).is_some(), "{name}");
        }
        assert_eq!(
            Op::ALL
                .iter()
                .filter(|(_, op)| rules(*op).is_none())
                .count(),
            2
        );
        assert!(rules(Op::NOP128).is_some());
        let beyond = Sqe {
            opcode: Op::ALL.len() as u8,
            ..Sqe::zeroed()
        };
        assert_eq!(refused(beyond), Some(Errno::EINVAL));
    }

    #[test]
    fn flags() {
        let with = |op, flags| refused(Sqe { flags, ..sqe(op) });
        assert_eq!(with(Op::NOP, 0x7f & !IOSQE_BUFFER_SELECT), None);
        assert_eq!(with(Op::NOP, 0x80), Some(Errno::EINVAL));
        assert_eq!(with(Op::RECV, IOSQE_BUFFER_SELECT), None);
        let select = with(Op::FSYNC, IOSQE_BUFFER_SELECT);
        assert_eq!(select, Some(Errno::EOPNOTSUPP));
    }

    #[test]
    fn fields_without_a_use() {
        let fsync = Sqe {
            off: 1,
            len: 1,
            op_flags: 1,
            ..sqe(Op::FSYNC)
        };
        assert_eq!(refused(fsync), None);
        assert_eq!(refused(Sqe { addr: 1, ..fsync }), Some(Errno::EINVAL));
        let buf_index = Sqe {
            buf_index: 1,
            ..fsync
        };
        assert_eq!(refused(buf_index), Some(Errno::EINVAL));
        assert_eq!(refused(Sqe { ioprio: 1, ..fsync }), Some(Errno::EINVAL));
        let message = Sqe {
            personality: 1,
            ..sqe(Op::MSG_RING)
        };
        assert_eq!(refused(message), Some(Errno::EINVAL));
    }

    #[test]
    fn rings_that_poll_the_disk() {
        assert!(check(&sqe(Op::READ_FIXED), true).is_ok());
        assert_eq!(check(&sqe(Op::FSYNC), true), Err(Errno::EINVAL));
    }
}
