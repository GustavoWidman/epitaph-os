//! Routes that go or change because an interface, an address or a nexthop
//! object did.
//!
//! They may be as many as a program cared to add, so they do not go at once.
//! A [`Sweep`] counts from the moment it begins: whoever looks for a route or
//! lists them passes over those that it takes and finds the others as it
//! leaves them, so that no packet sees anything between the state before and
//! the one after. [`Tables::go_on`] then takes them out of the tables, some at
//! a time.

use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
    vec::Vec,
};
use core::net::IpAddr;

use super::{Flow, Found, Hop, Prefix, Route, Table, Tables};
use crate::{
    nexthop::Leads,
    pieces::{Edit, Pieces},
};

/// What goes from the routes.
#[derive(Clone)]
pub enum Sweep {
    /// The routes that `takes` picks.
    Routes {
        takes: Arc<dyn Fn(&Route) -> bool + Send + Sync>,
        /// Nobody hears of those of IPv4, as on Linux when they go with an
        /// interface.
        is_quiet: bool,
    },
    /// Interface `oif`, from the routes of a family with several hops of
    /// their own. The last hop stays.
    Hops { oif: u32, v6: bool },
    /// Addresses, as the sources that IPv6 routes prefer.
    Sources(Arc<BTreeSet<IpAddr>>),
    /// The nexthop objects in `leads`. The routes that name one lead where it
    /// does, or go if it did. One that drops packets has them show as on
    /// interface `loopback`.
    Nexthops {
        leads: Arc<BTreeMap<u32, Option<Leads>>>,
        loopback: u32,
        /// Those that change are told of. Of those that go, Linux tells for
        /// IPv6 alone.
        is_told: bool,
    },
}

/// What is told of a route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum News {
    Gone(Route),
    Changed(Route),
}

/// What becomes of a route.
enum Fate {
    Stays,
    /// It goes, and nobody hears of it if that is `true`.
    Goes(bool),
    /// It changes, and is told of if that is `true`.
    Becomes(Route, bool),
}

impl Sweep {
    fn fate(&self, route: &Route) -> Fate {
        let v6 = route.dst.addr.is_ipv6();
        match self {
            Sweep::Routes { takes, is_quiet } if takes(route) => Fate::Goes(*is_quiet && !v6),
            Sweep::Hops { oif, v6: family }
                if *family == v6 && !route.several().is_empty() && route.nexthop() == 0 =>
            {
                let kept: Vec<Hop> = route.hops().filter(|hop| hop.oif != *oif).collect();
                if kept.is_empty() || kept.len() == route.several().len() {
                    return Fate::Stays;
                }
                let mut route = route.clone();
                route.set_hops(&kept);
                Fate::Becomes(route, false)
            }
            Sweep::Sources(lost) if v6 && route.prefsrc.is_some_and(|it| lost.contains(&it)) => {
                let route = Route {
                    prefsrc: None,
                    ..route.clone()
                };
                Fate::Becomes(route, false)
            }
            Sweep::Nexthops {
                leads,
                loopback,
                is_told,
            } => match leads.get(&route.nexthop()) {
                None => Fate::Stays,
                Some(None) => Fate::Goes(!v6),
                Some(Some(leads)) => {
                    let mut route = route.clone();
                    route.follow(route.nexthop(), leads, *loopback);
                    Fate::Becomes(route, *is_told)
                }
            },
            _ => Fate::Stays,
        }
    }
}

/// The sweeps that are not over, in their order.
#[derive(Clone, Default)]
pub(super) struct Leaving {
    pending: VecDeque<Sweep>,
    /// How many sweeps were over before the first of them.
    over: u64,
    /// The destinations that some are over for, wherever they are, by table:
    /// all but those that began after as many as this.
    settled: Arc<BTreeMap<(u32, Prefix), u64>>,
    /// The table and the destination that the first of them came to, and how
    /// many of the routes there it left behind it.
    last: Option<((u32, Prefix), usize)>,
}

impl Leaving {
    /// How many of the sweeps, from the first on, are over for `place`.
    fn settled(&self, place: (u32, Prefix)) -> usize {
        let settled = self.settled.get(&place).copied().unwrap_or(0);
        settled.saturating_sub(self.over) as usize
    }

    /// What all of them make of `route`.
    fn fate(&self, route: &Route) -> Fate {
        let settled = self.settled((route.table, route.dst));
        let mut fate = Fate::Stays;
        for sweep in self.pending.range(settled..) {
            let route = match &fate {
                Fate::Becomes(route, _) => route,
                _ => route,
            };
            match sweep.fate(route) {
                Fate::Stays => {}
                Fate::Goes(is_quiet) => return Fate::Goes(is_quiet),
                Fate::Becomes(route, is_told) => {
                    let was_told = matches!(fate, Fate::Becomes(_, true));
                    fate = Fate::Becomes(route, is_told || was_told);
                }
            }
        }
        fate
    }

    pub(super) fn takes(&self, route: &Route) -> bool {
        matches!(self.fate(route), Fate::Goes(_))
    }

    /// Shows `route` to `visit` as it is in the end, if it still is there.
    /// Otherwise it is as if `visit` returned `true`.
    pub(super) fn show(&self, route: &Route, visit: impl FnOnce(&Route) -> bool) -> bool {
        match self.fate(route) {
            Fate::Stays => visit(route),
            Fate::Goes(_) => true,
            Fate::Becomes(route, _) => visit(&route),
        }
    }

    /// Where the nexthop object that `route` names leads, if one of the
    /// sweeps changes that.
    fn leads(&self, route: &Route) -> Option<&Leads> {
        let settled = self.settled((route.table, route.dst));
        let mut pending = self.pending.range(settled..).rev();
        pending.find_map(|sweep| match sweep {
            Sweep::Nexthops { leads, .. } => leads.get(&route.nexthop())?.as_ref(),
            _ => None,
        })
    }

    /// The way of `flow` over `route`.
    #[cold]
    pub(super) fn way<'a>(
        &'a self,
        route: &'a Route,
        flow: &Flow,
        usable: impl Fn(&Hop) -> bool,
    ) -> Option<Found<'a>> {
        let (hop, source) = match self.fate(route) {
            Fate::Stays => (route.choose(flow, usable)?, route.prefsrc),
            Fate::Goes(_) => return None,
            Fate::Becomes(route, _) => (route.choose(flow, usable)?, route.prefsrc),
        };
        Some(Found {
            route,
            hop,
            source,
            leads: self.leads(route),
        })
    }
}

impl Fate {
    /// Gives `tell` what is told of `route`.
    fn edit(self, route: &Route, tell: &mut impl FnMut(News)) -> Edit<Route> {
        match self {
            Fate::Stays => Edit::Keep,
            Fate::Goes(is_quiet) => {
                if !is_quiet {
                    tell(News::Gone(route.clone()));
                }
                Edit::Remove
            }
            Fate::Becomes(changed, is_told) => {
                if is_told {
                    tell(News::Changed(changed.clone()));
                }
                Edit::Replace(changed)
            }
        }
    }
}

/// How much one step does.
pub struct Budget {
    /// How many routes it looks at,
    pub looks: usize,
    /// and how many it changes.
    pub changes: usize,
}

impl Budget {
    fn is_spent(&self) -> bool {
        self.looks == 0 || self.changes == 0
    }
}

impl Tables {
    /// Begins `sweep`, behind those that are not over.
    pub fn sweep(&mut self, sweep: Sweep) {
        if let Sweep::Nexthops { leads, .. } = &sweep {
            let several = |leads: &Leads| matches!(leads, Leads::Hops(hops) if hops.len() > 1);
            self.particular |= leads.values().flatten().any(several);
        }
        let leaving = self.leaving.get_or_insert_default();
        Arc::make_mut(leaving).pending.push_back(sweep);
    }

    pub fn is_sweeping(&self) -> bool {
        self.leaving.is_some()
    }

    /// Goes on with the first sweep that is not over, behind the destination
    /// it came to, as far as `budget` lets it. Gives `tell` what is told of the
    /// routes. Returns whether the sweep is over.
    pub fn go_on(&mut self, budget: &mut Budget, mut tell: impl FnMut(News)) -> bool {
        let Some(leaving) = &self.leaving else {
            return true;
        };
        let sweep = leaving.pending[0].clone();
        let (settled, over) = (leaving.settled.clone(), leaving.over);
        let mut last = leaving.last;
        // These keep the nodes that the walk is at, as the tables change.
        let tables = self.tables.clone();
        let is_over = lists(&tables, last.map(|(place, _)| place), |table, routes| {
            if budget.is_spent() {
                return false;
            }
            let place = (table, routes[0].dst);
            let behind = last.filter(|(last, _)| *last == place);
            let mut at = behind.map_or(0, |(_, behind)| behind);
            let mut stop = None;
            if settled.get(&place).is_none_or(|settled| *settled <= over) {
                // Nothing is copied where every route stays.
                let changes = |route: &Route| !matches!(sweep.fate(route), Fate::Stays);
                let mut stays = 0;
                for route in routes.from(at) {
                    if stays == budget.looks || changes(route) {
                        stop = Some(at + stays);
                        break;
                    }
                    stays += 1;
                }
                budget.looks -= stays;
                at += stays;
            }
            if stop.is_some() && !budget.is_spent() {
                stop = self.edit(place.0, place.1, |list| {
                    list.edit(at, |route| {
                        if budget.is_spent() {
                            return Edit::Stop;
                        }
                        budget.looks -= 1;
                        let fate = sweep.fate(route);
                        budget.changes -= usize::from(!matches!(fate, Fate::Stays));
                        fate.edit(route, &mut tell)
                    })
                });
            }
            last = Some((place, stop.unwrap_or(usize::MAX)));
            stop.is_none()
        });
        self.forget_empty_tables();
        let leaving = Arc::make_mut(self.leaving.as_mut().expect("it is not over"));
        leaving.last = last;
        if is_over {
            leaving.last = None;
            leaving.pending.pop_front();
            leaving.over += 1;
            if leaving.pending.is_empty() {
                self.leaving = None;
            }
        }
        is_over
    }

    /// Finishes the sweeps for the routes to `dst` in table `id`, which are
    /// about to change: what comes there from now on stays, whatever the sweeps
    /// take. Gives `tell` what is told of the routes.
    pub fn settle(&mut self, id: u32, dst: Prefix, tell: impl FnMut(News)) {
        if !self.is_sweeping() {
            return;
        }
        if !self.at(id, dst).is_empty() {
            let leaving = self.leaving.clone().expect("they are not over");
            self.settle_with((id, dst), |route| leaving.fate(route), tell);
            self.forget_empty_tables();
        }
        // Nothing else has a hold on it that would have it copied each time.
        let leaving = Arc::make_mut(self.leaving.as_mut().expect("they are not over"));
        let begun = leaving.over + leaving.pending.len() as u64;
        Arc::make_mut(&mut leaving.settled).insert((id, dst), begun);
    }

    fn settle_with(
        &mut self,
        (id, dst): (u32, Prefix),
        fate: impl Fn(&Route) -> Fate,
        mut tell: impl FnMut(News),
    ) {
        self.edit(id, dst, |list| {
            list.edit(0, |route| fate(route).edit(route, &mut tell));
        });
    }
}

/// Offers `visit` the routes to each destination in each of `tables`, from
/// those of the table to the destination `first` on, until it returns `false`.
/// Returns whether it never did.
fn lists(
    tables: &Pieces<Table>,
    first: Option<(u32, Prefix)>,
    mut visit: impl FnMut(u32, &Pieces<Route>) -> bool,
) -> bool {
    let table = first.map_or(0, |(id, _)| tables.partition_point(|table| table.id < id));
    tables.from(table).all(|table| {
        let first = first.filter(|(id, _)| *id == table.id).map(|(_, dst)| dst);
        [false, true].into_iter().all(|v6| {
            let is_past = first.is_some_and(|dst| dst.addr.is_ipv6() && !v6);
            let first = first.filter(|dst| dst.addr.is_ipv6() == v6);
            is_past || table.lists(v6, first, |routes| visit(table.id, routes))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::route::{scope, table, Insert, Kind, NoRoute};
    use core::{
        fmt::Debug,
        net::{Ipv4Addr, Ipv6Addr},
    };

    const TABLES: [u32; 3] = [100, table::MAIN, table::LOCAL];

    /// Numbers that look random.
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, end: u32) -> u32 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 32) as u32 % end
        }

        /// One of a few addresses, so that routes hold and meet others.
        fn address(&mut self, v6: bool) -> IpAddr {
            let (high, low) = (self.below(4), self.below(300));
            if v6 {
                Ipv6Addr::new(0xfd00, high as u16, 0, 0, 0, 0, 0, low as u16).into()
            } else {
                Ipv4Addr::from(10 << 24 | high << 16 | low).into()
            }
        }

        fn route(&mut self) -> Route {
            let v6 = self.below(2) == 1;
            let short = [0, 8, 16, 24, 30][self.below(5) as usize];
            let len = if self.below(3) > 0 { 32 } else { short };
            let len = if v6 { len * 4 } else { len };
            let dst = Prefix::masked(self.address(v6), len).unwrap();
            let id = TABLES[self.below(3) as usize];
            let mut route = Route::new(id, dst, Kind::Unicast);
            route.metric = self.below(3);
            route.scope = scope::LINK;
            route.prefsrc = (self.below(2) == 1).then(|| self.address(v6));
            let hops: Vec<Hop> = (0..=self.below(3) * self.below(2))
                .map(|_| Hop {
                    gateway: Some(self.address(v6)),
                    oif: 1 + self.below(4),
                    onlink: false,
                    weight: 1,
                })
                .collect();
            route.set_hops(&hops);
            if self.below(3) == 0 {
                route.follow(1 + self.below(4), &self.leads(v6), 1);
            }
            route
        }

        fn leads(&mut self, v6: bool) -> Leads {
            let hop = |numbers: &mut Numbers| Hop {
                gateway: Some(numbers.address(v6)),
                oif: 1 + numbers.below(4),
                onlink: false,
                weight: 1,
            };
            match self.below(4) {
                0 => Leads::Blackhole,
                count => Leads::Hops((0..count).map(|_| hop(self)).collect()),
            }
        }

        fn sweep(&mut self) -> Sweep {
            let oif = 1 + self.below(4);
            match self.below(4) {
                0 => Sweep::Routes {
                    takes: Arc::new(move |route| route.oif == oif),
                    is_quiet: self.below(2) == 1,
                },
                1 => Sweep::Hops {
                    oif,
                    v6: self.below(2) == 1,
                },
                2 => {
                    let v6 = self.below(2) == 1;
                    let ids = [1 + self.below(4), 1 + self.below(4)];
                    let leads = ids.map(|id| {
                        let stays = self.below(3) > 0;
                        (id, stays.then(|| self.leads(v6)))
                    });
                    Sweep::Nexthops {
                        leads: Arc::new(leads.into()),
                        loopback: 1,
                        is_told: self.below(2) == 1,
                    }
                }
                _ => {
                    let lost = (0..200).map(|_| self.address(true));
                    Sweep::Sources(Arc::new(lost.collect()))
                }
            }
        }
    }

    fn listed(tables: &Tables) -> Vec<Route> {
        let mut all = Vec::new();
        for id in TABLES {
            for v6 in [false, true] {
                tables.each(id, v6, None, |_, route| {
                    all.push(route.clone());
                    true
                });
            }
        }
        all
    }

    /// Where a packet goes, without what of the route nobody asks for, and
    /// which interfaces the route passes if it names a nexthop object.
    #[allow(clippy::type_complexity)]
    fn way(
        tables: &Tables,
        flow: &Flow,
    ) -> Result<(Prefix, Hop, Option<IpAddr>, [bool; 5]), NoRoute> {
        let found = tables.lookup(flow, |_| true)?;
        let named = found.route.nexthop() != 0;
        let passes = [0, 1, 2, 3, 4].map(|oif| named && found.passes(oif));
        Ok((found.route.dst, found.hop, found.source, passes))
    }

    fn agree(one: &Tables, other: &Tables, numbers: &mut Numbers) {
        assert_eq!(listed(one), listed(other));
        for _ in 0..50 {
            let v6 = numbers.below(2) == 1;
            let flow = Flow {
                oif: numbers.below(4),
                hash: numbers.below(u32::MAX),
                ..Flow::to(numbers.address(v6))
            };
            assert_eq!(way(one, &flow), way(other, &flow));
            let local = |tables: &Tables| tables.local(flow.dst, None);
            assert_eq!(local(one), local(other));
            let near = |tables: &Tables| {
                let found = tables.on_link(table::MAIN, flow.dst, flow.oif);
                found.map(|found| (found.route.dst, found.hop))
            };
            assert_eq!(near(one), near(other));
        }
    }

    /// Whoever looks sees the end of all sweeps from their beginning on,
    /// whatever is done of them, and what is added meanwhile.
    #[test]
    fn a_sweep_counts_from_its_beginning() {
        for seed in 1..=60 {
            let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15 ^ seed << 40);
            let mut tables = Tables::new();
            for _ in 0..400 {
                let _ = tables.insert(numbers.route(), Insert::APPEND);
            }
            let mut end = tables.clone();
            let (mut told, mut wanted) = (Vec::new(), Vec::new());
            let mut left = 1 + numbers.below(4);
            for _ in 0..left {
                let sweep = numbers.sweep();
                tables.sweep(sweep.clone());
                end.sweep(sweep);
                let mut budget = Budget {
                    looks: usize::MAX,
                    changes: usize::MAX,
                };
                assert!(end.go_on(&mut budget, |news| wanted.push(news)));
                assert!(!end.is_sweeping());
            }
            let mut steps = 0;
            while tables.is_sweeping() {
                agree(&tables, &end, &mut numbers);
                if numbers.below(3) == 0 {
                    let route = numbers.route();
                    tables.settle(route.table, route.dst, |news| told.push(news));
                    let added = tables.insert(route.clone(), Insert::APPEND);
                    assert_eq!(added, end.insert(route, Insert::APPEND));
                    agree(&tables, &end, &mut numbers);
                }
                let (looks, changes) = (1 + numbers.below(60) as usize, 9);
                let mut budget = Budget { looks, changes };
                left -= u32::from(tables.go_on(&mut budget, |news| told.push(news)));
                steps += 1;
            }
            assert_eq!(left, 0);
            assert!(steps > 5);
            agree(&tables, &end, &mut numbers);
            assert_eq!(heard(&told), heard(&wanted), "seed {seed}");
        }
    }

    /// The routes that `told` says are gone, and those it says only changed.
    /// How often one did depends on how many sweeps it saw at once.
    fn heard(told: &[News]) -> (Vec<impl Ord + Debug>, BTreeSet<impl Ord + Debug>) {
        let key = |route: &Route| (route.table, route.dst, route.metric, route.nexthop());
        let (mut gone, mut changed) = (Vec::new(), BTreeSet::new());
        for news in told {
            match news {
                News::Gone(route) => gone.push(key(route)),
                News::Changed(route) => {
                    changed.insert(key(route));
                }
            }
        }
        gone.sort();
        changed.retain(|route| gone.binary_search(route).is_err());
        (gone, changed)
    }

    /// A step goes on where the last ended, however many routes stay.
    #[test]
    fn no_step_looks_twice() {
        let mut tables = Tables::new();
        for n in 0..10_000u32 {
            let dst = Prefix::new(Ipv4Addr::from(10 << 24 | n).into(), 32).unwrap();
            let mut route = Route::new(table::MAIN, dst, Kind::Unicast);
            route.oif = 1 + n / 9000;
            tables.insert(route, Insert::ADD).unwrap();
        }
        let looks = Arc::new(core::sync::atomic::AtomicUsize::new(0));
        let counted = looks.clone();
        tables.sweep(Sweep::Routes {
            takes: Arc::new(move |route| {
                counted.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                route.oif == 2
            }),
            is_quiet: true,
        });
        let mut steps = 1;
        let none = |_| panic!("nobody hears of these");
        while !tables.go_on(
            &mut Budget {
                looks: 500,
                changes: 100,
            },
            none,
        ) {
            steps += 1;
        }
        // One look finds what goes, and another takes it.
        assert_eq!(looks.load(core::sync::atomic::Ordering::Relaxed), 11_000);
        assert!((28..=30).contains(&steps), "{steps} steps");
        assert_eq!(listed(&tables).len(), 9000);
    }

    /// A step ends among the routes to one destination, and the next goes on
    /// there.
    #[test]
    fn a_step_ends_within_a_destination() {
        let dst = Prefix::new(Ipv4Addr::new(10, 0, 0, 1).into(), 32).unwrap();
        let mut tables = Tables::new();
        for metric in 0..1000 {
            let mut route = Route::new(table::MAIN, dst, Kind::Unicast);
            (route.metric, route.oif) = (metric, 1 + metric % 2);
            tables.insert(route, Insert::ADD).unwrap();
        }
        tables.sweep(Sweep::Routes {
            takes: Arc::new(|route| route.oif == 2),
            is_quiet: false,
        });
        let (mut told, mut steps) = (Vec::new(), 0);
        while tables.is_sweeping() {
            let before = told.len();
            let (looks, changes) = if steps % 2 == 0 { (1000, 7) } else { (30, 100) };
            tables.go_on(&mut Budget { looks, changes }, |news| match news {
                News::Gone(route) => told.push(route.metric),
                News::Changed(_) => unreachable!(),
            });
            assert!(told.len() - before <= changes.min(looks / 2));
            assert_eq!(listed(&tables).len(), 500);
            steps += 1;
        }
        assert!(told.into_iter().eq((0..500).map(|n| 2 * n + 1)));
        assert!(steps > 40);
        assert_eq!(tables.at(table::MAIN, dst).len(), 500);
    }
}
