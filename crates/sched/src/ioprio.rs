//! The priorities of I/O that `ioprio_set` gives to threads. They order
//! nothing here: the kernel hands every request to the device at once.

use abi::{sched::*, Errno};

use super::{Policy, Result, Scheduling};

/// A class and a level in it, as programs write them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Priority(u16);

impl Priority {
    /// What a thread has that nobody gave one.
    pub const NONE: Priority = Priority(0);

    const fn new(class: u32, level: u32) -> Priority {
        Priority((class << IOPRIO_CLASS_SHIFT | level) as u16)
    }

    /// What a program asks for, and whether that takes a privilege.
    pub fn parse(asked: u32) -> Result<(Priority, bool)> {
        let priority = Priority(asked as u16);
        let level = asked % IOPRIO_NR_LEVELS;
        match priority.class() {
            IOPRIO_CLASS_NONE if level != 0 => Err(Errno::EINVAL),
            class if class > IOPRIO_CLASS_IDLE => Err(Errno::EINVAL),
            class => Ok((priority, class == IOPRIO_CLASS_RT)),
        }
    }

    pub const fn to_bits(self) -> u16 {
        self.0
    }

    pub const fn from_bits(bits: u16) -> Priority {
        Priority(bits)
    }

    fn class(self) -> u32 {
        u32::from(self.0) >> IOPRIO_CLASS_SHIFT
    }

    /// The priority the I/O of a thread has, which follows from how the
    /// thread is scheduled when nobody gave it one.
    pub fn of(self, thread: Scheduling) -> Priority {
        if self.class() != IOPRIO_CLASS_NONE {
            return self;
        }
        let class = match thread.policy {
            Policy::Idle => IOPRIO_CLASS_IDLE,
            policy if policy.is_realtime() => IOPRIO_CLASS_RT,
            _ => IOPRIO_CLASS_BE,
        };
        Priority::new(class, (i32::from(thread.nice) + 20) as u32 / 5)
    }

    /// The one that goes first.
    pub fn best(self, other: Priority) -> Priority {
        Priority(self.0.min(other.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHIFT: u32 = IOPRIO_CLASS_SHIFT;

    #[test]
    fn classes_are_checked() {
        let parse = |class: u32, level: u32| {
            let parsed = Priority::parse(class << SHIFT | level);
            parsed.map(|(priority, privileged)| (priority.to_bits(), privileged))
        };
        assert_eq!(parse(0, 0), Ok((0, false)));
        assert_eq!(parse(0, 1), Err(Errno::EINVAL));
        assert_eq!(parse(1, 7), Ok((0x2007, true)));
        assert_eq!(parse(2, 7), Ok((0x4007, false)));
        assert_eq!(parse(3, 0), Ok((0x6000, false)));
        assert_eq!(parse(4, 0), Err(Errno::EINVAL));
    }

    #[test]
    fn a_thread_without_one_has_what_its_scheduling_says() {
        let default = Scheduling::DEFAULT;
        assert_eq!(Priority::NONE.of(default).to_bits(), 0x4004);
        let nice = Scheduling {
            nice: 19,
            ..default
        };
        assert_eq!(Priority::NONE.of(nice).to_bits(), 0x4007);
        let idle = Scheduling {
            policy: Policy::Idle,
            ..default
        };
        assert_eq!(Priority::NONE.of(idle).to_bits(), 0x6004);
        let own = Priority::from_bits(0x4001);
        assert_eq!(own.of(idle), own);
        assert_eq!(own.best(Priority::from_bits(0x2007)).to_bits(), 0x2007);
    }
}
