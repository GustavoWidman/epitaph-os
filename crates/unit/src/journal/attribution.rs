//! The journal's view of a sender's unit. Only log attribution may use it.

use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use super::Sender;
use crate::manager::Pid;
use crate::name::Name;
use crate::value::{Usec, SEC};

// Use systemd's fallback bound regardless of installed memory.
const CAPACITY: usize = 128;
const EXPIRY: Usec = 5 * SEC;

struct Context {
    sender: Sender,
    sampled: Usec,
    unit: Option<Rc<str>>,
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
    pub fn unit(
        &mut self,
        sender: Sender,
        now: Usec,
        lookup: impl FnOnce(Pid) -> Option<Name>,
    ) -> Option<Rc<str>> {
        while let Some(&(time, pid)) = self.ages.first() {
            if now.saturating_sub(time) < EXPIRY {
                break;
            }
            self.forget(pid);
        }
        let pid = sender.pid;
        if let Some(context) = self.senders.get(&pid) {
            if context.sender == sender && now.saturating_sub(context.sampled) < SEC {
                return context.unit.clone();
            }
            self.forget(pid);
        }
        if self.senders.len() == CAPACITY {
            let &(_, oldest) = self.ages.first().unwrap();
            self.forget(oldest);
        }
        let unit = lookup(pid).map(|name| Rc::from(name.as_str()));
        self.ages.insert((now, pid));
        self.senders.insert(
            pid,
            Context {
                sender,
                sampled: now,
                unit: unit.clone(),
            },
        );
        unit
    }

    pub fn forget(&mut self, pid: Pid) {
        if let Some(context) = self.senders.remove(&pid) {
            self.ages.remove(&(context.sampled, pid));
        }
    }

    pub fn stopped(&mut self, name: &Name) {
        self.senders.retain(|&pid, context| {
            if context.unit.as_deref() == Some(name.as_str()) {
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
