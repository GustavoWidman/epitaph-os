//! `PTRACE_GET_SYSCALL_INFO` and `PTRACE_SET_SYSCALL_INFO`: what a system
//! call stop says about the call, the same for every architecture.

use abi::{
    ptrace::{SyscallInfo, SyscallInfoOp},
    Errno, Pod,
};

/// The largest error number as a call returns it. A result below it is a
/// value.
const LOWEST_ERROR: i64 = -4095;

/// A system call that a thread is about to make.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Call {
    pub number: i32,
    pub arguments: [u64; 6],
}

/// What a system call left in the register of its result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Value(i64),
    /// The error number, negative.
    Error(i64),
}

impl Outcome {
    pub fn of(result: u64) -> Outcome {
        match result as i64 {
            error @ LOWEST_ERROR..=-1 => Outcome::Error(error),
            value => Outcome::Value(value),
        }
    }

    pub fn result(self) -> u64 {
        match self {
            Outcome::Value(result) | Outcome::Error(result) => result as u64,
        }
    }
}

/// What a stop is, of those that system calls cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallInfo {
    /// Some other stop.
    None,
    Entry(Call),
    Exit(Outcome),
    /// A filter sent the call to the tracer, with these 16 bits.
    Seccomp(Call, u32),
}

impl CallInfo {
    fn op(&self) -> SyscallInfoOp {
        match self {
            CallInfo::None => SyscallInfoOp::PTRACE_SYSCALL_INFO_NONE,
            CallInfo::Entry(_) => SyscallInfoOp::PTRACE_SYSCALL_INFO_ENTRY,
            CallInfo::Exit(_) => SyscallInfoOp::PTRACE_SYSCALL_INFO_EXIT,
            CallInfo::Seccomp(..) => SyscallInfoOp::PTRACE_SYSCALL_INFO_SECCOMP,
        }
    }

    /// The structure, and how many of its bytes say something.
    pub fn encode(&self, arch: u32, pc: u64, sp: u64) -> (SyscallInfo, usize) {
        let mut info = SyscallInfo::zeroed();
        info.op = self.op().0;
        info.arch = arch;
        info.instruction_pointer = pc;
        info.stack_pointer = sp;
        let mut set_call = |call: &Call| {
            info.data[0] = call.number as i64 as u64;
            info.data[1..7].copy_from_slice(&call.arguments);
        };
        let len = match self {
            CallInfo::None => 24,
            CallInfo::Entry(call) => {
                set_call(call);
                80
            }
            CallInfo::Exit(outcome) => {
                info.data[0] = outcome.result();
                info.data[1] = u64::from(matches!(outcome, Outcome::Error(_)));
                33
            }
            CallInfo::Seccomp(call, data) => {
                set_call(call);
                info.data[7] = u64::from(*data);
                84
            }
        };
        (info, len)
    }

    /// What `info` changes the stop to, which must be of the kind it is.
    /// What a filter said stays.
    pub fn decode(&self, info: &SyscallInfo) -> Result<CallInfo, Errno> {
        if info.flags != 0 || info.reserved != 0 || info.op != self.op().0 {
            return Err(Errno::EINVAL);
        }
        let call = || {
            let number = i32::try_from(info.data[0] as i64).map_err(|_| Errno::ERANGE)?;
            let mut arguments = [0; 6];
            arguments.copy_from_slice(&info.data[1..7]);
            Ok(Call { number, arguments })
        };
        match *self {
            CallInfo::None => Err(Errno::EINVAL),
            CallInfo::Entry(_) => Ok(CallInfo::Entry(call()?)),
            CallInfo::Exit(_) => {
                let value = info.data[0] as i64;
                Ok(CallInfo::Exit(match info.data[1] as u8 {
                    0 => Outcome::Value(value),
                    _ => Outcome::Error(value),
                }))
            }
            // The last word is reserved.
            CallInfo::Seccomp(..) if info.data[7] >> 32 != 0 => Err(Errno::EINVAL),
            CallInfo::Seccomp(_, data) => Ok(CallInfo::Seccomp(call()?, data)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALL: Call = Call {
        number: -1,
        arguments: [1, 2, 3, 4, 5, u64::MAX],
    };

    #[test]
    fn each_kind_has_its_length_and_reads_back() {
        for (info, want) in [
            (CallInfo::Entry(CALL), 80),
            (CallInfo::Exit(Outcome::of(-2i64 as u64)), 33),
            (CallInfo::Exit(Outcome::of(1 << 40)), 33),
            (CallInfo::Seccomp(CALL, 0xffff), 84),
        ] {
            let (encoded, len) = info.encode(7, 8, 9);
            assert_eq!(len, want, "{info:?}");
            assert_eq!(encoded.stack_pointer, 9);
            assert_eq!(info.decode(&encoded), Ok(info));
        }
        let (none, len) = CallInfo::None.encode(7, 8, 9);
        assert_eq!((none.op, len), (0, 24));
        assert_eq!(CallInfo::None.decode(&none), Err(Errno::EINVAL));
    }

    #[test]
    fn errors_are_what_lies_in_their_range() {
        assert_eq!(Outcome::of(0), Outcome::Value(0));
        assert_eq!(Outcome::of(-4095i64 as u64), Outcome::Error(-4095));
        assert_eq!(Outcome::of(-4096i64 as u64), Outcome::Value(-4096));
    }

    #[test]
    fn changes_must_fit_the_stop() {
        let entry = CallInfo::Entry(CALL);
        let (good, _) = entry.encode(0, 0, 0);
        let refused = |change: &dyn Fn(&mut SyscallInfo)| {
            let mut info = good;
            change(&mut info);
            entry.decode(&info).unwrap_err()
        };
        assert_eq!(refused(&|info| info.op = 2), Errno::EINVAL);
        assert_eq!(refused(&|info| info.flags = 1), Errno::EINVAL);
        assert_eq!(refused(&|info| info.reserved = 1), Errno::EINVAL);
        assert_eq!(refused(&|info| info.data[0] = 1 << 32), Errno::ERANGE);
    }
}
