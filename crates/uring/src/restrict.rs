//! The restrictions a ring can be given before it is enabled: which
//! operations, flags and registrations whoever it is handed to may use.

use abi::{uring::*, Errno};

/// A set of small numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Set([u64; 4]);

impl Set {
    fn insert(&mut self, at: u8) {
        self.0[usize::from(at / 64)] |= 1 << (at % 64);
    }

    fn has(&self, at: u8) -> bool {
        self.0[usize::from(at / 64)] & 1 << (at % 64) != 0
    }
}

/// What is allowed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restrictions {
    registers: Set,
    operations: Set,
    flags_allowed: u8,
    flags_required: u8,
}

impl Restrictions {
    pub fn new(list: &[Restriction]) -> Result<Restrictions, Errno> {
        let mut all = Restrictions::default();
        for one in list {
            match one.opcode {
                IORING_RESTRICTION_REGISTER_OP if u32::from(one.what) < IORING_REGISTER_LAST => {
                    all.registers.insert(one.what);
                }
                IORING_RESTRICTION_SQE_OP if usize::from(one.what) < Op::ALL.len() => {
                    all.operations.insert(one.what);
                }
                IORING_RESTRICTION_SQE_FLAGS_ALLOWED => all.flags_allowed = one.what,
                IORING_RESTRICTION_SQE_FLAGS_REQUIRED => all.flags_required = one.what,
                _ => return Err(Errno::EINVAL),
            }
        }
        Ok(all)
    }

    /// Whether `sqe` may be submitted.
    pub fn allows(&self, sqe: &Sqe) -> bool {
        let required = self.flags_required;
        self.operations.has(sqe.opcode)
            && sqe.flags & required == required
            && sqe.flags & !(self.flags_allowed | required) == 0
    }

    /// Whether `io_uring_register` may be called with `opcode`.
    pub fn allows_register(&self, opcode: u32) -> bool {
        u8::try_from(opcode).is_ok_and(|opcode| self.registers.has(opcode))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::Pod;

    fn one(opcode: u16, what: u8) -> Restriction {
        Restriction {
            opcode,
            what,
            ..Restriction::zeroed()
        }
    }

    fn sqe(op: Op, flags: u8) -> Sqe {
        Sqe {
            opcode: op as u8,
            flags,
            ..Sqe::zeroed()
        }
    }

    #[test]
    fn only_what_is_listed() {
        let all = Restrictions::new(&[
            one(IORING_RESTRICTION_SQE_OP, Op::WRITE as u8),
            one(IORING_RESTRICTION_SQE_FLAGS_ALLOWED, IOSQE_IO_LINK),
            one(IORING_RESTRICTION_SQE_FLAGS_REQUIRED, IOSQE_FIXED_FILE),
            one(
                IORING_RESTRICTION_REGISTER_OP,
                IORING_REGISTER_BUFFERS as u8,
            ),
        ])
        .unwrap();
        assert!(all.allows(&sqe(Op::WRITE, IOSQE_FIXED_FILE)));
        assert!(all.allows(&sqe(Op::WRITE, IOSQE_FIXED_FILE | IOSQE_IO_LINK)));
        assert!(!all.allows(&sqe(Op::WRITE, 0)));
        assert!(!all.allows(&sqe(Op::WRITE, IOSQE_FIXED_FILE | IOSQE_ASYNC)));
        assert!(!all.allows(&sqe(Op::READ, IOSQE_FIXED_FILE)));
        assert!(all.allows_register(IORING_REGISTER_BUFFERS));
        assert!(!all.allows_register(IORING_REGISTER_FILES));
        assert!(!all.allows_register(u32::MAX));
    }

    #[test]
    fn none_at_all_allow_nothing() {
        let all = Restrictions::new(&[]).unwrap();
        assert!(!all.allows(&sqe(Op::NOP, 0)));
    }

    #[test]
    fn unknown_ones_are_refused() {
        for wrong in [
            one(4, 0),
            one(IORING_RESTRICTION_SQE_OP, Op::ALL.len() as u8),
            one(IORING_RESTRICTION_REGISTER_OP, IORING_REGISTER_LAST as u8),
        ] {
            assert_eq!(Restrictions::new(&[wrong]), Err(Errno::EINVAL));
        }
    }
}
