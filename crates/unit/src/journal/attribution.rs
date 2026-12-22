//! The journal's view of a sender: its unit, its program and its group. Only
//! log attribution may use it.

use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use super::{Process, Sender};
use crate::manager::Pid;
use crate::name::Name;
use crate::value::{Usec, SEC};

// Use systemd's fallback bound regardless of installed memory.
const CAPACITY: usize = 128;
const EXPIRY: Usec = 5 * SEC;

/// What the entries of a sender say of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Description {
    pub unit: Option<Rc<str>>,
    pub process: Rc<Process>,
}

struct Context {
    sender: Sender,
    sampled: Usec,
    known: Description,
}

#[derive(Default)]
pub struct Attribution {
    senders: HashMap<Pid, Context>,
    ages: BTreeSet<(Usec, Pid)>,
}

impl Attribution {
    /// As in systemd, a cgroup move can leave journal attribution up to one
    /// second behind. Hits never extend that interval. A credential change
    /// forces an immediate lookup, even for a previously unattributed sender.
    /// What a lookup no longer finds stays as it was.
    pub fn describe(
        &mut self,
        sender: Sender,
        now: Usec,
        lookup: impl FnOnce(Pid) -> (Option<Name>, Process),
    ) -> Description {
        while let Some(&(time, pid)) = self.ages.first() {
            if now.saturating_sub(time) < EXPIRY {
                break;
            }
            self.forget(pid);
        }
        let pid = sender.pid;
        let mut before = None;
        if let Some(context) = self.senders.get(&pid) {
            if context.sender == sender {
                if now.saturating_sub(context.sampled) < SEC {
                    return context.known.clone();
                }
                before = Some(context.known.clone());
            }
            self.forget(pid);
        }
        if self.senders.len() == CAPACITY {
            let &(_, oldest) = self.ages.first().unwrap();
            self.forget(oldest);
        }
        let (unit, mut process) = lookup(pid);
        let mut unit = unit.map(|name| Rc::from(name.as_str()));
        if let Some(before) = before {
            unit = unit.or(before.unit);
            process.keep(&before.process);
        }
        let known = Description {
            unit,
            process: process.into(),
        };
        self.ages.insert((now, pid));
        self.senders.insert(
            pid,
            Context {
                sender,
                sampled: now,
                known: known.clone(),
            },
        );
        known
    }

    pub fn forget(&mut self, pid: Pid) {
        if let Some(context) = self.senders.remove(&pid) {
            self.ages.remove(&(context.sampled, pid));
        }
    }

    pub fn stopped(&mut self, name: &Name) {
        self.senders.retain(|&pid, context| {
            if context.known.unit.as_deref() == Some(name.as_str()) {
                self.ages.remove(&(context.sampled, pid));
                return false;
            }
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: Sender = Sender {
        pid: 7,
        uid: 1,
        gid: 2,
    };

    impl Attribution {
        fn unit(
            &mut self,
            sender: Sender,
            now: Usec,
            lookup: impl FnOnce(Pid) -> Option<Name>,
        ) -> Option<Rc<str>> {
            let lookup = |pid| (lookup(pid), Process::default());
            self.describe(sender, now, lookup).unit
        }
    }

    #[test]
    fn a_sender_that_ended_is_described_as_before() {
        let mut cache = Attribution::default();
        let mut process = Process::default();
        process.set_program(b"cat\n", b"/bin/cat", b"cat\0");
        let unit = Name::new("a.service");
        let first = cache.describe(SENDER, 0, |_| (Some(unit), process));
        let ended = cache.describe(SENDER, SEC, |_| (None, Process::default()));
        assert_eq!((&ended.unit, &ended.process), (&first.unit, &first.process));
        let other = Sender { uid: 9, ..SENDER };
        let other = cache.describe(other, SEC + 1, |_| (None, Process::default()));
        assert_eq!(
            (other.unit, *other.process == Process::default()),
            (None, true)
        );
    }

    #[test]
    fn a_move_is_seen_one_second_after_the_sample() {
        let mut cache = Attribution::default();
        cache.unit(SENDER, 1, |_| Some(Name::new("a.service")));
        assert_eq!(
            cache.unit(SENDER, SEC, |_| unreachable!()).as_deref(),
            Some("a.service")
        );
        assert_eq!(
            cache
                .unit(SENDER, SEC + 1, |_| Some(Name::new("b.service")))
                .as_deref(),
            Some("b.service")
        );
    }

    #[test]
    fn reused_pid_after_reap_gets_a_new_unit_even_with_the_same_credentials() {
        let mut cache = Attribution::default();
        cache.unit(SENDER, 1, |_| Some(Name::new("a.service")));
        cache.forget(SENDER.pid);
        assert_eq!(
            cache
                .unit(SENDER, 2, |_| Some(Name::new("b.service")))
                .as_deref(),
            Some("b.service")
        );
    }

    #[test]
    fn credentials_and_unit_stop_invalidate_early() {
        let mut cache = Attribution::default();
        cache.unit(SENDER, 0, |_| None);
        assert!(cache.unit(SENDER, 1, |_| unreachable!()).is_none());
        let changed = Sender { gid: 3, ..SENDER };
        let unit = Name::new("a.service");
        assert!(cache.unit(changed, 2, |_| Some(unit.clone())).is_some());
        cache.stopped(&unit);
        assert!(cache.unit(changed, 3, |_| None).is_none());
        assert_eq!(cache.ages.len(), 1);
    }

    #[test]
    fn both_indexes_are_bounded_and_idle_senders_expire() {
        let mut cache = Attribution::default();
        for pid in 1..=CAPACITY as Pid + 1 {
            cache.unit(Sender { pid, ..SENDER }, pid as Usec, |_| None);
        }
        assert_eq!(cache.senders.len(), CAPACITY);
        assert_eq!(cache.ages.len(), CAPACITY);
        assert!(!cache.senders.contains_key(&1));
        cache.unit(SENDER, EXPIRY + CAPACITY as Usec + 1, |_| None);
        assert_eq!(cache.senders.len(), 1);
        assert_eq!(cache.ages.len(), 1);
    }
}
