use super::*;
use alloc::vec;

const OPTIONS: usize = 128 << 10;
const LIMITS: Limits = Limits {
    groups: 20,
    sources: 64,
    memory: OPTIONS,
};
const LINK: u32 = 2;
const START: Instant = Instant(1_000_000_000);

fn group(at: u32) -> Key {
    let group = Ipv6Addr::new(0xff15, 0, 0, 0, 0, 0, (at >> 16) as u16, at as u16);
    (LINK, group.into())
}

fn source(at: u32) -> IpAddr {
    Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, (at >> 16) as u16, at as u16).into()
}

fn random() -> impl FnMut() -> u64 {
    let mut state = 88172645463325252u64;
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    }
}

impl Memberships {
    fn ask(&mut self, socket: u64, key: Key, change: Change) -> Result<Option<bool>, Refused> {
        self.change(socket, key, change, &LIMITS, START)
    }

    /// Everything that is told until `until`, a call at a time.
    fn tell_all(&mut self, until: Instant, random: &mut dyn FnMut() -> u64) -> Vec<Vec<Told>> {
        let mut calls = Vec::new();
        while let Some(next) = self.next().filter(|next| *next <= until) {
            calls.push(self.expire(next.max(START), random));
        }
        calls
    }

    fn is_empty(&self) -> bool {
        self.groups.is_empty()
            && self.sockets.is_empty()
            && self.pending.is_empty()
            && self.due.is_empty()
            && self.last.is_empty()
    }
}

fn query(version: Version, group: IpAddr) -> Message {
    Message::Query(Query {
        version,
        group,
        sources: Vec::new(),
        delay: Duration::from_secs(10),
        interval: Duration::from_secs(125),
        robustness: 2,
    })
}

const JOIN: Change = Change::Join(Filter {
    include: false,
    sources: Vec::new(),
});

const EVERY: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

#[test]
fn sources_come_in_pieces() {
    let mut held = Memberships::default();
    let mut wanted = Vec::new();
    // Most have none, and those that have some have more than a piece.
    for at in 0..150 {
        held.ask(1, group(at), JOIN).unwrap();
        for from in (0..5).filter(|_| at % 40 == 0) {
            let block = Change::Source {
                include: false,
                add: true,
                source: source(from),
            };
            held.ask(1, group(at), block).unwrap();
            wanted.push([group(at).1, source(from)]);
        }
    }
    let mut next = Some(Bound::Unbounded);
    let mut all = Vec::new();
    while let Some(first) = next {
        let (some, then) = held.sources(LINK, true, first, 3);
        assert!(some.len() <= 3);
        all.extend(some.iter().map(|&(name, _)| name));
        next = then;
    }
    assert_eq!(all, wanted);
    let last = Bound::Excluded([group(40).1, source(2)]);
    let (some, _) = held.sources(LINK, true, last, 3);
    let some: Vec<_> = some.iter().map(|&(name, _)| name).collect();
    assert_eq!(some[..2], wanted[8..10]);
}

#[test]
fn groups_are_charged_to_the_socket() {
    let mut held = Memberships::default();
    let most = (1..).find(|&at| held.ask(1, group(at), JOIN).is_err());
    // `sock_kmalloc` keeps what a socket has below `optmem_max`.
    assert_eq!(most, Some((OPTIONS as u32 - 1) / 56 + 1));
    assert_eq!(held.ask(1, group(9999), JOIN), Err(Refused::Memory));
    // Each socket has its own, and gets back what it leaves.
    assert_eq!(held.ask(2, group(9999), JOIN), Ok(Some(true)));
    assert_eq!(held.ask(1, group(1), Change::Leave), Ok(Some(false)));
    assert_eq!(held.ask(1, group(9999), JOIN), Ok(None));
    while held.leave_any(1, START).is_some() {}
    assert_eq!(held.ask(1, group(1), JOIN), Ok(Some(true)));
}

#[test]
fn both_families_and_one_interface_count() {
    let mut held = Memberships::default();
    held.ask(1, group(1), JOIN).unwrap();
    held.ask(1, group(2), JOIN).unwrap();
    held.ask(2, group(2), JOIN).unwrap();
    let v4 = Ipv4Addr::new(239, 0, 0, 1).into();
    held.ask(1, (LINK, v4), JOIN).unwrap();
    held.ask(1, (LINK + 1, v4), JOIN).unwrap();
    assert!(held.exceeds(LINK, 2));
    assert!(!held.exceeds(LINK, 3));
    assert!(held.exceeds(LINK + 1, 0));
    assert!(!held.exceeds(LINK + 1, 1));
}

#[test]
fn few_groups_of_ipv4() {
    let mut held = Memberships::default();
    let group = |at: u8| (LINK, IpAddr::from([239, 1, 1, at]));
    for at in 0..20 {
        assert_eq!(held.ask(1, group(at), JOIN), Ok(Some(true)));
    }
    assert_eq!(held.ask(1, group(20), JOIN), Err(Refused::Many));
    assert_eq!(held.ask(1, group(3), JOIN), Err(Refused::Joined));
    assert_eq!(held.ask(1, self::group(1), JOIN), Ok(Some(true)));
    assert_eq!(held.ask(1, group(3), Change::Leave), Ok(Some(false)));
    assert_eq!(held.ask(1, group(20), JOIN), Ok(Some(true)));
}

#[test]
fn sources_are_charged_too() {
    let mut held = Memberships::default();
    let mut filled = 0;
    let refused = 'all: loop {
        filled += 1;
        for at in 0..LIMITS.sources as u32 {
            let change = Change::Source {
                include: true,
                add: true,
                source: source(at),
            };
            if let Err(refused) = held.ask(1, group(filled), change) {
                break 'all refused;
            }
        }
    };
    assert_eq!(refused, Refused::Many);
    assert_eq!(filled as usize, OPTIONS / (56 + 24 + 16 * 70) + 1);
}

#[test]
fn a_query_is_answered_in_pieces() {
    const GROUPS: u32 = 5000;
    for version in [Version::Sources, Version::Legacy] {
        let mut held = Memberships::default();
        let random = &mut random();
        for at in 0..GROUPS {
            held.ask(u64::from(at / 1000), group(at), JOIN).unwrap();
        }
        held.tell_all(START + Duration::from_secs(60), random);
        held.input(LINK, true, query(version, EVERY), START, random);
        // Another router asks meanwhile.
        held.input(LINK, true, query(version, EVERY), START, random);
        let calls = held.tell_all(START + Duration::from_secs(10), random);
        assert!(calls.iter().all(|told| told.len() <= BATCH));
        let mut told: Vec<Key> = calls.iter().flatten().map(|told| told.key).collect();
        told.sort_unstable();
        assert_eq!(told, (0..GROUPS).map(group).collect::<Vec<_>>());
        assert!(calls.iter().flatten().all(|told| told.version == version));
        assert_eq!(held.next(), None);
    }
}

#[test]
fn a_query_about_a_group_is_about_no_other() {
    let mut held = Memberships::default();
    let random = &mut random();
    for at in 0..10 {
        held.ask(1, group(at), JOIN).unwrap();
    }
    held.tell_all(START + Duration::from_secs(60), random);
    held.input(
        LINK,
        true,
        query(Version::Sources, group(3).1),
        START,
        random,
    );
    held.input(
        LINK,
        true,
        query(Version::Sources, group(99).1),
        START,
        random,
    );
    let calls = held.tell_all(START + Duration::from_secs(10), random);
    let told: Vec<_> = calls.into_iter().flatten().collect();
    assert_eq!(
        told,
        [Told {
            key: group(3),
            version: Version::Sources,
            record: Record::Exclude,
            sources: vec![],
        }]
    );
}

#[test]
fn changes_do_not_pile_up() {
    let mut held = Memberships::default();
    let change = |add, at| Change::Source {
        include: false,
        add,
        source: source(at),
    };
    held.ask(1, group(1), JOIN).unwrap();
    held.tell_all(START + Duration::from_secs(60), &mut random());
    for at in 0..5000 {
        held.ask(1, group(1), change(true, at)).unwrap();
        held.ask(1, group(1), change(false, at)).unwrap();
        let reports = &held.pending[&group(1)];
        let named: usize = reports.iter().map(|report| report.sources.len()).sum();
        assert!(named <= MAX_PARTIAL && reports.len() <= MAX_PARTIAL);
    }
    let calls = held.tell_all(START + Duration::from_secs(60), &mut random());
    let last = calls.into_iter().flatten().last().unwrap();
    assert_eq!((last.record, last.sources), (Record::ToExclude, vec![]));
}

#[test]
fn many_sources_become_all() {
    let mut held = Memberships::default();
    let wanted = MAX_WANTED as u32 + 1;
    for at in 0..wanted {
        let change = Change::Source {
            include: true,
            add: true,
            source: source(at),
        };
        held.ask(u64::from(at), group(1), change).unwrap();
    }
    assert_eq!(held.groups[&group(1)].whole(), Filter::default());
    assert!(held.accepts(group(1), source(5)));
    assert!(!held.accepts(group(1), source(wanted)));
    held.leave_any(5, START);
    let whole = held.groups[&group(1)].whole();
    assert_eq!((whole.include, whole.sources.len()), (true, MAX_WANTED));
}

#[test]
fn nothing_stays_behind() {
    for forget in [false, true] {
        let mut held = Memberships::default();
        let random = &mut random();
        held.input(LINK, true, query(Version::Legacy, EVERY), START, random);
        for at in 0..200 {
            held.ask(1, group(at), JOIN).unwrap();
            held.ask(2, group(at), JOIN).unwrap();
        }
        held.tell_all(START + Duration::from_secs(1), random);
        if forget {
            held.forget(LINK);
        } else {
            for socket in [1, 2] {
                while held.leave_any(socket, START).is_some() {}
            }
            held.tell_all(START + Duration::from_secs(1), random);
        }
        assert!(held.is_empty());
    }
}

/// What the interface wants, from the filters of all sockets.
fn wants(filters: &BTreeMap<u64, Filter>, source: IpAddr) -> bool {
    filters
        .values()
        .any(|filter| filter.sources.contains(&source) == filter.include)
}

#[test]
fn the_interface_wants_what_any_socket_does() {
    let mut held = Memberships::default();
    let mut model: BTreeMap<u64, Filter> = BTreeMap::new();
    let random = &mut random();
    for _ in 0..20000 {
        let socket = random() % 4;
        let sources: BTreeSet<_> = (0..random() % 4)
            .map(|_| source((random() % 5) as u32))
            .collect();
        let filter = Filter {
            include: random().is_multiple_of(2),
            sources: sources.into_iter().collect(),
        };
        let change = match random() % 3 {
            0 => JOIN,
            1 => Change::Leave,
            _ => Change::Replace(filter.clone()),
        };
        let next = match &change {
            Change::Join(filter) => Some(filter.clone()),
            Change::Replace(filter) if !filter.include || !filter.sources.is_empty() => {
                Some(filter.clone())
            }
            _ => None,
        };
        let was_joined = !model.is_empty();
        let Ok(joined) = held.ask(socket, group(1), change) else {
            continue;
        };
        match next {
            Some(next) => model.insert(socket, next),
            None => model.remove(&socket),
        };
        assert_eq!(joined.is_some(), was_joined == model.is_empty());
        let whole = held.groups.get(&group(1)).map(Group::whole);
        for at in 0..6 {
            let source = source(at);
            let wanted = wants(&model, source);
            assert_eq!(held.accepts(group(1), source), wanted);
            assert_eq!(
                whole.as_ref().is_some_and(|whole| accepts(whole, source)),
                wanted
            );
            for socket in 0..4 {
                let filter = model.get(&socket);
                assert_eq!(
                    held.wants(socket, group(1), source),
                    filter.map(|filter| filter.sources.contains(&source) == filter.include)
                );
            }
        }
    }
}

#[test]
fn a_socket_says_its_groups() {
    let mut held = Memberships::default();
    let v4 = |last| IpAddr::V4(Ipv4Addr::new(239, 0, 0, last));
    let some = Filter {
        include: true,
        sources: vec![Ipv4Addr::new(192, 0, 2, 1).into()],
    };
    let wanted = [
        ((LINK, v4(1)), Filter::default()),
        ((LINK + 1, v4(1)), some),
        ((LINK, v4(2)), Filter::default()),
        (group(1), Filter::default()),
    ];
    for (key, filter) in wanted.iter().rev() {
        held.ask(1, *key, Change::Join(filter.clone())).unwrap();
    }
    held.ask(2, (LINK, v4(3)), JOIN).unwrap();
    let mut last = None;
    for (key, filter) in &wanted {
        assert_eq!(held.group_after(1, last), Some((*key, filter)));
        last = Some(*key);
    }
    assert_eq!(held.group_after(1, last), None);
    assert_eq!(held.group_after(3, None), None);
    let again = held.ask(1, (LINK, v4(1)), JOIN);
    assert_eq!(again, Err(Refused::Joined));
}

/// What `held` has to say when another one goes on from it, in which `sockets`
/// are in their groups again.
fn goes_on(held: &Memberships, sockets: &[u64]) -> Memberships {
    let mut next = Memberships::default();
    let mut last = None;
    while let Some((place, router)) = held.router_after(last) {
        next.hear_again(place, router);
        last = Some(place);
    }
    for &socket in sockets {
        let mut last = None;
        while let Some((key, filter)) = held.group_after(socket, last) {
            next.ask(socket, key, Change::Join(filter.clone())).unwrap();
            last = Some(key);
        }
    }
    let mut last = None;
    while let Some(key) = held.told_after(last) {
        let less = held.less(key);
        let less = less.map(|(repeats, sources)| (repeats, sources.collect()));
        next.tell_again(key, held.is_last(key), less, START);
        last = Some(key);
    }
    next
}

fn records(held: &mut Memberships) -> Vec<(Version, Record, Vec<IpAddr>)> {
    let told = held.tell_all(START + Duration::from_secs(60), &mut random());
    let told = told.into_iter().flatten();
    told.map(|one| (one.version, one.record, one.sources))
        .collect()
}

#[test]
fn a_leave_goes_on() {
    let leave = (Version::Sources, Record::ToInclude, vec![]);
    let mut held = Memberships::default();
    held.ask(1, group(1), JOIN).unwrap();
    records(&mut held);
    held.ask(1, group(1), Change::Leave).unwrap();
    // Before the first time and before the second one.
    let mut next = goes_on(&held, &[1]);
    assert_eq!(records(&mut next), [leave.clone(), leave.clone()]);
    held.expire(START + Duration::from_millis(1), &mut random());
    let mut next = goes_on(&held, &[1]);
    assert_eq!(records(&mut next), [leave]);
    assert!(next.is_empty());
    records(&mut held);
    assert_eq!(records(&mut goes_on(&held, &[1])), []);
}

#[test]
fn fewer_sources_go_on() {
    let some = |sources: &[u32]| Filter {
        include: true,
        sources: sources.iter().map(|at| source(*at)).collect(),
    };
    let all = |sources| some(sources).sources;
    let mut held = Memberships::default();
    held.ask(1, group(1), Change::Join(some(&[1, 2, 3, 4])))
        .unwrap();
    records(&mut held);
    for left in [&[1, 3, 4][..], &[1, 4]] {
        held.ask(1, group(1), Change::Replace(some(left))).unwrap();
    }
    let version = Version::Sources;
    let allow = (version, Record::Allow, all(&[1, 4]));
    let block = (version, Record::Block, all(&[2, 3]));
    let told = records(&mut goes_on(&held, &[1]));
    for one in [&allow, &block] {
        assert_eq!(told.iter().filter(|told| *told == one).count(), 2);
    }
    assert_eq!(told.len(), 4);

    // From all sources to some, which says the rest as well.
    held.ask(1, group(1), Change::Leave).unwrap();
    held.ask(1, group(1), JOIN).unwrap();
    records(&mut held);
    held.ask(1, group(1), Change::Replace(some(&[7]))).unwrap();
    let whole = (version, Record::ToInclude, all(&[7]));
    assert_eq!(
        records(&mut goes_on(&held, &[1])),
        [whole.clone(), whole.clone()]
    );
    // Somebody else wants all by now.
    held.ask(2, group(1), JOIN).unwrap();
    let told = records(&mut goes_on(&held, &[1, 2]));
    assert_eq!(told, vec![(version, Record::ToExclude, vec![]); 2]);
}

#[test]
fn an_older_router_goes_on() {
    for (version, leaves) in [(Version::Legacy, 1), (Version::Igmp1, 0)] {
        let key = (LINK, IpAddr::from([239, 1, 1, 1]));
        let mut held = Memberships::default();
        held.ask(1, key, JOIN).unwrap();
        let every = Ipv4Addr::UNSPECIFIED.into();
        held.input(LINK, false, query(version, every), START, &mut random());
        held.expire(START + Duration::from_secs(20), &mut random());
        assert!(held.is_last(key));
        let mut next = goes_on(&held, &[1]);
        assert_eq!(next.version(LINK, false, START), version);
        // Before it says a word of its own.
        next.ask(1, key, Change::Leave).unwrap();
        let told = records(&mut next);
        assert_eq!(told, vec![(version, Record::ToInclude, vec![]); leaves]);

        held.ask(1, key, Change::Leave).unwrap();
        let told = records(&mut goes_on(&held, &[1]));
        assert_eq!(told, vec![(version, Record::ToInclude, vec![]); leaves]);
    }
}
