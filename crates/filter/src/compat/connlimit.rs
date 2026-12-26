//! xt_connlimit: how many connections an address, or a network, has.

use alloc::collections::BTreeMap;
use core::ops::Bound;

use abi::Errno;
use net::{netlink::AttributeWriter, Instant};

use super::Info;
use crate::{
    conntrack::{Conn, List},
    context::Context,
    data::{Registers, Verdict},
    expr::{need, Build, Expression, Keeps, Place},
    ipset::Charge,
    lock::Lock,
    recent::Key,
    ruleset::Table,
    wire::Result,
};

/// `XT_CONNLIMIT_*`
const INVERTED: u32 = 1;
const DESTINATION: u32 = 2;

/// An address in the zone with this number.
type Whose = (Key, u16);

/// The connections of each address that has any.
struct Counts {
    lists: BTreeMap<Whose, List>,
    /// How many connections all lists have together.
    held: usize,
    charge: Charge,
    /// Where the next cleaning goes on: a list, and a connection in it.
    next: (Bound<Whose>, u32),
}

impl Counts {
    /// What a connection counts for: its list may be the only one that still
    /// knows it, and may have no other.
    const COST: usize = size_of::<Conn>() + size_of::<(Whose, List)>();
    /// How many connections one packet looks at for other addresses.
    const CLEANED: usize = 16;

    /// Says that there are `held` now, unless that is too many.
    fn hold(&mut self, held: usize) -> bool {
        let fits = self.charge.resize(held * Self::COST);
        if fits {
            self.held = held;
        }
        fits
    }

    /// Forgets some connections that ended, of addresses that may never come
    /// back. Every packet of a new address goes on where the last one
    /// stopped, so all of them get their turn.
    fn clean(&mut self, now: Instant) {
        let mut ended = 0;
        for _ in 0..Self::CLEANED {
            let (from, id) = self.next;
            let Some((&whose, list)) = self.lists.range_mut((from, Bound::Unbounded)).next() else {
                self.next = (Bound::Unbounded, 0);
                break;
            };
            let id = match from == Bound::Included(whose) {
                true => id,
                false => 0,
            };
            let before = list.len();
            self.next = match list.forget(id, 1, now) {
                Some(rest) => (Bound::Included(whose), rest),
                None => (Bound::Excluded(whose), 0),
            };
            ended += before - list.len();
            if list.is_empty() {
                self.lists.remove(&whose);
            }
        }
        self.hold(self.held - ended);
    }

    /// One step of counting the connections of `whose`, that of the packet
    /// among them. The first step is from nothing.
    fn count(&mut self, whose: Whose, from: Option<u32>, context: &Context) -> Step {
        let now = context.host.now();
        let own = context.meta.track.conn.as_ref();
        let (count, is_new) = match self.lists.get_mut(&whose) {
            Some(list) => {
                let before = list.len();
                let rest = list.review(from, now);
                let count = list.len();
                let is_new = own.is_some_and(|own| list.lacks(own));
                if count == 0 {
                    self.lists.remove(&whose);
                }
                self.hold(self.held - (before - count));
                if let Some(rest) = rest {
                    return Step::More(rest);
                }
                (count, is_new)
            }
            None => {
                self.clean(now);
                (0, own.is_some())
            }
        };
        let Some(own) = own else {
            // It counts for itself.
            return Step::Count(count as u32 + 1);
        };
        if !is_new {
            return Step::Count(count as u32);
        }
        if self.held >= context.host.most_connections() || !self.hold(self.held + 1) {
            return Step::Full;
        }
        self.lists.entry(whose).or_default().add(own.clone());
        Step::Count(count as u32 + 1)
    }
}

/// What a step of counting ends with.
enum Step {
    /// The next one goes on from this connection. The lock is free meanwhile.
    More(u32),
    Count(u32),
    /// There is no room for the connection.
    Full,
}

pub(super) struct Rule {
    info: Info,
    counts: Lock<Counts>,
}

impl Rule {
    pub(super) fn parse(info: Info, build: &Build) -> Result<Rule> {
        let allowance = build.batch.allowance().ok_or(Errno::ENOENT)?;
        Ok(Rule {
            info,
            counts: Lock::new(Counts {
                lists: BTreeMap::new(),
                held: 0,
                charge: allowance.charge(0).ok_or(Errno::ENOMEM)?,
                next: (Bound::Unbounded, 0),
            }),
        })
    }
}

impl Expression for Rule {
    fn name(&self) -> &'static str {
        "match"
    }

    fn title(&self) -> &'static str {
        self.info.known.name
    }

    fn keeps(&self) -> Keeps {
        Keeps::Unknown
    }

    fn write(&self, out: &mut AttributeWriter, _: &Table, _: bool) {
        self.info.write(out);
    }

    fn check(&self, place: &Place) -> Result<()> {
        self.info.validate(place)
    }

    fn run(&self, _: &mut Registers, context: &mut Context, _: &Table) -> Verdict {
        let fields = self.info.fields();
        let (most, flags) = (fields.u32(16), fields.u32(20));
        let address = match flags & DESTINATION {
            0 => context.datagram.src,
            _ => context.datagram.dst,
        };
        let conn = context.meta.track.conn.as_ref();
        let zone = conn.map_or(0, |conn| conn.zone.id);
        let whose = (Key::new(address).masked(fields.array(0)), zone);
        let mut from = None;
        loop {
            let step = self.counts.lock().count(whose, from, context);
            return match step {
                Step::More(rest) => {
                    from = Some(rest);
                    continue;
                }
                Step::Full => Verdict::Drop,
                Step::Count(count) if (count > most) != (flags & INVERTED != 0) => {
                    Verdict::Continue
                }
                Step::Count(_) => Verdict::Break,
            };
        }
    }

    fn needs(&self) -> u32 {
        need::TRACK
    }
}
