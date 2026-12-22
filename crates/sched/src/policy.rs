//! How threads are scheduled, and who may change it.

use abi::{sched::*, Errno};

use super::Result;

/// The highest priority of a real-time thread; the lowest is 1.
const HIGHEST_PRIORITY: u32 = 99;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Policy {
    Other,
    /// Runs until it waits, or one of a higher priority comes.
    Fifo,
    /// Takes turns with those of its priority.
    RoundRobin,
    /// Like `Other`, for work that keeps a CPU busy and nobody waits for.
    Batch,
    /// Runs when nothing else does.
    Idle,
}

impl Policy {
    pub fn from_number(number: u32) -> Option<Policy> {
        Some(match number {
            SCHED_OTHER => Policy::Other,
            SCHED_FIFO => Policy::Fifo,
            SCHED_RR => Policy::RoundRobin,
            SCHED_BATCH => Policy::Batch,
            SCHED_IDLE => Policy::Idle,
            _ => return None,
        })
    }

    pub fn number(self) -> u32 {
        match self {
            Policy::Other => SCHED_OTHER,
            Policy::Fifo => SCHED_FIFO,
            Policy::RoundRobin => SCHED_RR,
            Policy::Batch => SCHED_BATCH,
            Policy::Idle => SCHED_IDLE,
        }
    }

    pub fn is_realtime(self) -> bool {
        matches!(self, Policy::Fifo | Policy::RoundRobin)
    }

    /// The lowest and the highest priority a thread of policy `number` has.
    pub fn priorities(number: u32) -> Result<(u32, u32)> {
        match Policy::from_number(number) {
            Some(policy) if policy.is_realtime() => Ok((1, HIGHEST_PRIORITY)),
            Some(_) => Ok((0, 0)),
            None if number == SCHED_DEADLINE => Ok((0, 0)),
            None => Err(Errno::EINVAL),
        }
    }
}

/// Which of two tasks a CPU runs: the one of the higher rank, whatever the
/// other did so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Rank(u8);

impl Rank {
    /// A CPU without a task.
    pub const NOTHING: Rank = Rank(0);
    /// `SCHED_IDLE`.
    pub const IDLE: Rank = Rank(1);
    pub const ORDINARY: Rank = Rank(2);

    pub fn is_realtime(self) -> bool {
        self > Rank::ORDINARY
    }

    /// The real-time priority, 1 to 99, or 0.
    pub fn priority(self) -> u8 {
        self.0.saturating_sub(Rank::ORDINARY.0)
    }

    pub const fn to_bits(self) -> u8 {
        self.0
    }

    pub const fn from_bits(bits: u8) -> Rank {
        Rank(bits)
    }
}

/// How a thread is scheduled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scheduling {
    pub policy: Policy,
    /// 1 to 99 for a real-time policy, else 0.
    pub priority: u8,
    /// How much the thread gives way to others, -20 to 19. It matters under
    /// `Other` and `Batch`, and stays what it is meanwhile.
    pub nice: i8,
    /// What the thread forks starts without its privileges.
    pub reset_on_fork: bool,
}

/// What a call asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// A policy, and whether to reset what the thread forks; `None` leaves
    /// both.
    pub policy: Option<(Policy, bool)>,
    pub priority: u32,
    /// For the policies it matters under.
    pub nice: i32,
}

/// What the one who asks may do to the thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights {
    /// The thread belongs to the same user.
    pub owner: bool,
    /// `CAP_SYS_NICE`.
    pub capable: bool,
    /// The thread has capabilities that the one who asks may not hold up.
    pub outranked: bool,
    /// The thread's `RLIMIT_NICE` and `RLIMIT_RTPRIO`.
    pub nice_limit: u64,
    pub priority_limit: u64,
}

/// Whether an `RLIMIT_NICE` of `limit` lets a thread become as little nice
/// as `nice`.
fn nice_within(nice: i32, limit: u64) -> bool {
    (20 - nice) as u64 <= limit
}

/// Whether a thread of `from` may come to have the nice value `to`.
pub fn may_set_nice(from: i32, to: i32, rights: Rights) -> bool {
    to >= from || nice_within(to, rights.nice_limit) || rights.capable
}

impl Scheduling {
    pub const DEFAULT: Scheduling = Scheduling {
        policy: Policy::Other,
        priority: 0,
        nice: 0,
        reset_on_fork: false,
    };

    pub fn rank(self) -> Rank {
        match self.policy {
            Policy::Other | Policy::Batch => Rank::ORDINARY,
            Policy::Idle => Rank::IDLE,
            Policy::Fifo | Policy::RoundRobin => Rank(Rank::ORDINARY.0 + self.priority),
        }
    }

    /// How a thread starts that one of `self` makes.
    pub fn forked(self) -> Scheduling {
        if !self.reset_on_fork {
            return self;
        }
        let realtime = self.policy.is_realtime();
        Scheduling {
            policy: match realtime {
                true => Policy::Other,
                false => self.policy,
            },
            priority: 0,
            nice: if realtime { 0 } else { self.nice.max(0) },
            reset_on_fork: false,
        }
    }

    /// What `request` makes of `self`. `EINVAL` for what does not go
    /// together, `EPERM` for what `rights` do not allow.
    pub fn change(self, request: Request, rights: Rights) -> Result<Scheduling> {
        let kept = (self.policy, self.reset_on_fork);
        let (policy, reset_on_fork) = request.policy.unwrap_or(kept);
        let (lowest, highest) = Policy::priorities(policy.number())?;
        if !(lowest..=highest).contains(&request.priority) {
            return Err(Errno::EINVAL);
        }
        let weighs = matches!(policy, Policy::Other | Policy::Batch);
        let nice = request.nice.clamp(-20, 19);
        let nice = if weighs { nice as i8 } else { self.nice };
        let new = Scheduling {
            policy,
            priority: request.priority as u8,
            nice,
            reset_on_fork,
        };
        let allowed = rights.capable || rights.owner && self.may_become(new, rights);
        match allowed && !rights.outranked {
            true => Ok(new),
            false => Err(Errno::EPERM),
        }
    }

    /// Whether the limits allow `new`.
    fn may_become(self, new: Scheduling, rights: Rights) -> bool {
        let realtime = new.policy.is_realtime();
        let starts = realtime && new.policy != self.policy && rights.priority_limit == 0;
        let rises = new.priority > self.priority && u64::from(new.priority) > rights.priority_limit;
        // To stop being idle is to become less nice.
        let wakes = self.policy == Policy::Idle
            && new.policy != Policy::Idle
            && !nice_within(self.nice.into(), rights.nice_limit);
        let resets = self.reset_on_fork && !new.reset_on_fork;
        !starts
            && !rises
            && !wakes
            && !resets
            && may_set_nice(self.nice.into(), new.nice.into(), rights)
    }

    /// All of it as one number.
    pub const fn to_bits(self) -> u32 {
        (self.nice as u8 as u32)
            | (self.priority as u32) << 8
            | (self.policy as u32) << 16
            | (self.reset_on_fork as u32) << 24
    }

    /// The nice value of [`Scheduling::to_bits`].
    #[inline]
    pub const fn nice_of(bits: u32) -> i32 {
        bits as i8 as i32
    }

    pub fn from_bits(bits: u32) -> Scheduling {
        let [nice, priority, policy, reset] = bits.to_le_bytes();
        let policies = [
            Policy::Other,
            Policy::Fifo,
            Policy::RoundRobin,
            Policy::Batch,
            Policy::Idle,
        ];
        let policy = policies.into_iter().find(|&known| known as u8 == policy);
        Scheduling {
            policy: policy.unwrap_or(Policy::Other),
            priority,
            nice: nice as i8,
            reset_on_fork: reset != 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOBODY: Rights = Rights {
        owner: true,
        capable: false,
        outranked: false,
        nice_limit: 0,
        priority_limit: 0,
    };
    const ROOT: Rights = Rights {
        capable: true,
        ..NOBODY
    };

    fn ask(policy: Policy, priority: u32) -> Request {
        Request {
            policy: Some((policy, false)),
            priority,
            nice: 0,
        }
    }

    fn realtime(priority: u8) -> Scheduling {
        Scheduling {
            policy: Policy::Fifo,
            priority,
            ..Scheduling::DEFAULT
        }
    }

    #[test]
    fn priorities_go_with_real_time_policies() {
        let change = |policy, priority| Scheduling::DEFAULT.change(ask(policy, priority), ROOT);
        for policy in [Policy::Fifo, Policy::RoundRobin] {
            assert_eq!(change(policy, 0), Err(Errno::EINVAL));
            assert_eq!(change(policy, 100), Err(Errno::EINVAL));
            assert_eq!(change(policy, 99).map(|new| new.priority), Ok(99));
        }
        for policy in [Policy::Other, Policy::Batch, Policy::Idle] {
            assert_eq!(change(policy, 1), Err(Errno::EINVAL));
            assert_eq!(change(policy, 0).map(|new| new.policy), Ok(policy));
        }
    }

    #[test]
    fn a_user_becomes_real_time_as_far_as_the_limit() {
        let limited = |priority_limit| Rights {
            priority_limit,
            ..NOBODY
        };
        let change = |from: Scheduling, priority, limit| {
            let new = from.change(ask(Policy::Fifo, priority), limited(limit));
            new.map(|new| new.priority)
        };
        assert_eq!(change(Scheduling::DEFAULT, 1, 0), Err(Errno::EPERM));
        assert_eq!(change(Scheduling::DEFAULT, 5, 5), Ok(5));
        assert_eq!(change(Scheduling::DEFAULT, 6, 5), Err(Errno::EPERM));
        // What it has already it keeps, and may lower.
        assert_eq!(change(realtime(50), 50, 0), Ok(50));
        assert_eq!(change(realtime(50), 40, 0), Ok(40));
        assert_eq!(change(realtime(50), 51, 5), Err(Errno::EPERM));
        // Another real-time policy is a new one.
        let other = ask(Policy::RoundRobin, 10);
        assert_eq!(realtime(50).change(other, NOBODY), Err(Errno::EPERM));
        assert!(realtime(50).change(other, limited(1)).is_ok());
        assert!(realtime(50).change(ask(Policy::Other, 0), NOBODY).is_ok());
    }

    #[test]
    fn a_user_stops_being_idle_only_within_the_nice_limit() {
        let idle = Scheduling {
            policy: Policy::Idle,
            ..Scheduling::DEFAULT
        };
        let limited = |nice_limit| Rights {
            nice_limit,
            ..NOBODY
        };
        let other = ask(Policy::Other, 0);
        assert_eq!(idle.change(other, limited(19)), Err(Errno::EPERM));
        assert!(idle.change(other, limited(20)).is_ok());
        assert!(idle.change(ask(Policy::Idle, 0), NOBODY).is_ok());
    }

    #[test]
    fn nice_values_fall_only_within_the_limit() {
        let nicer = |nice| Request {
            nice,
            ..ask(Policy::Other, 0)
        };
        let change = |nice, nice_limit| {
            let rights = Rights {
                nice_limit,
                ..NOBODY
            };
            let new = Scheduling::DEFAULT.change(nicer(nice), rights);
            new.map(|new| new.nice)
        };
        assert_eq!(change(5, 0), Ok(5));
        assert_eq!(change(-5, 24), Err(Errno::EPERM));
        assert_eq!(change(-5, 25), Ok(-5));
    }

    #[test]
    fn another_users_thread_takes_the_capability() {
        let stranger = Rights {
            owner: false,
            ..NOBODY
        };
        let same = ask(Policy::Other, 0);
        let default = Scheduling::DEFAULT;
        assert_eq!(default.change(same, stranger), Err(Errno::EPERM));
        let capable = Rights {
            capable: true,
            ..stranger
        };
        assert_eq!(default.change(same, capable), Ok(default));
    }

    #[test]
    fn a_reset_on_fork_is_not_taken_back() {
        let request = |reset| Request {
            policy: Some((Policy::Other, reset)),
            priority: 0,
            nice: 0,
        };
        let set = Scheduling::DEFAULT.change(request(true), NOBODY);
        let set = set.expect("anyone may set it");
        assert!(set.reset_on_fork);
        assert_eq!(set.change(request(false), NOBODY), Err(Errno::EPERM));
        let kept = Request {
            policy: None,
            ..request(false)
        };
        assert_eq!(set.change(kept, NOBODY), Ok(set));
        assert!(set.change(request(false), ROOT).is_ok());
    }

    #[test]
    fn what_a_thread_forks_starts_as_it_or_without_its_privileges() {
        assert_eq!(realtime(9).forked(), realtime(9));
        let reset = |from: Scheduling| Scheduling {
            reset_on_fork: true,
            ..from
        };
        let nice = |nice| Scheduling {
            nice,
            ..Scheduling::DEFAULT
        };
        assert_eq!(reset(realtime(9)).forked(), nice(0));
        assert_eq!(reset(nice(-5)).forked(), nice(0));
        assert_eq!(reset(nice(5)).forked(), nice(5));
    }

    #[test]
    fn ranks_order_the_policies() {
        let rank = |policy, priority| {
            let scheduling = Scheduling {
                policy,
                priority,
                ..Scheduling::DEFAULT
            };
            let bits = Scheduling {
                nice: -7,
                ..scheduling
            }
            .to_bits();
            assert_eq!(Scheduling::from_bits(bits).rank(), scheduling.rank());
            assert_eq!(Scheduling::nice_of(bits), -7);
            scheduling.rank()
        };
        let ranks = [
            Rank::NOTHING,
            rank(Policy::Idle, 0),
            rank(Policy::Batch, 0),
            rank(Policy::RoundRobin, 1),
            rank(Policy::Fifo, 99),
        ];
        assert!(ranks.is_sorted_by(|a, b| a < b));
        assert_eq!(rank(Policy::Other, 0), rank(Policy::Batch, 0));
    }
}
