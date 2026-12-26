//! xt_connlimit: how many connections an address, or a network, has.

use alloc::{collections::BTreeMap, sync::Arc};
use core::ops::Bound;

use abi::Errno;
use net::{netlink::AttributeWriter, Instant};

use super::Info;
use crate::{
    conntrack::{self, Conn, Counted, List},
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

impl conntrack::Counts for Rule {
    fn some(&self, last: Option<Counted>, some: &mut [Counted]) -> usize {
        let counts = self.counts.lock();
        let last = last.and_then(|last| Some(((last.whose.0?, last.whose.1), last.id)));
        let lists = match last {
            Some((whose, _)) => counts.lists.range(whose..),
            None => counts.lists.range(..),
        };
        let conns = lists.flat_map(|(&whose, list)| {
            let from = match last {
                Some((of, id)) if of == whose => id.checked_add(1),
                _ => Some(0),
            };
            let conns = from.map(|from| list.since(from)).into_iter().flatten();
            conns.map(move |conn| Counted::of((Some(whose.0), whose.1), conn))
        });
        let mut count = 0;
        for (place, one) in some.iter_mut().zip(conns) {
            *place = one;
            count += 1;
        }
        count
    }

    fn count_again(&self, (address, zone): conntrack::Whose, conn: Arc<Conn>) {
        let Some(address) = address else {
            return;
        };
        let mut counts = self.counts.lock();
        counts.held += 1;
        let cost = counts.held * Counts::COST;
        counts.charge.must_resize(cost);
        counts.lists.entry((address, zone)).or_default().add(conn);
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
        Keeps::Connections
    }

    fn counts(&self) -> Option<&dyn conntrack::Counts> {
        Some(self)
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
