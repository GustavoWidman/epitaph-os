//! [`Line`] and [`Watchers`] against plain vectors.

use std::sync::{Arc, Mutex};

use vfs::{Line, PollEvents, Room, Watcher, WatcherRoom, Watchers};

/// Small deterministic pseudo-random numbers (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

/// Adds `member` as the owner of a lock does.
fn push(line: &mut Line<u64>, member: u64) -> u64 {
    let mut room = Room::new();
    for _ in 0..3 {
        match line.push(member, &mut room) {
            Ok(place) => return place,
            Err(_) => room.make().unwrap(),
        }
    }
    panic!("the line needs more and more");
}

fn add(watchers: &mut Watchers, watcher: &Arc<dyn Watcher>, events: PollEvents) {
    let mut room = WatcherRoom::new();
    for _ in 0..4 {
        if watchers.add(watcher, events, &mut room) {
            return;
        }
        room.make().unwrap();
    }
    panic!("the watchers need more and more");
}

#[test]
fn members_leave_from_anywhere() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let (mut line, mut model) = (Line::new(), Vec::new());
    let mut longest = 0;
    for round in 0..60_000u64 {
        // Grows past a thousand, more than are kept in one piece, and shrinks
        // to none, again and again.
        let grows = (round / 6000).is_multiple_of(2);
        match random.below(8) {
            0 => {
                let most = [random.below(4), 300][usize::from(random.below(64) == 0)];
                let part = random.below(7) as u64;
                let start = match random.below(2) {
                    0 => 0,
                    _ => line.next_place() - random.below(model.len() + 1) as u64,
                };
                let end = match random.below(2) {
                    0 => u64::MAX,
                    _ => start + random.below(model.len() + 1) as u64,
                };
                let is_meant = |one: &u64| one % 7 == part;
                let mut got = Vec::new();
                let count = line.extract(start..end, most as u32, is_meant, |place, one| {
                    assert!(model.contains(&(place, one)));
                    got.push(one);
                });
                let want: Vec<u64> = model
                    .iter()
                    .filter(|(place, _)| (start..end).contains(place))
                    .map(|&(_, one)| one)
                    .filter(|one| one % 7 == part)
                    .take(most)
                    .collect();
                assert_eq!((count as usize, &got), (want.len(), &want));
                model.retain(|(_, one)| !want.contains(one));
            }
            choice if (choice < 7) == grows || model.is_empty() => {
                model.push((push(&mut line, round), round));
            }
            _ => {
                let (place, one) = model.remove(random.below(model.len()));
                assert_eq!(line.remove(place), Some(one));
                assert_eq!(line.remove(place), None);
            }
        }
        assert_eq!(line.len(), model.len());
        assert_eq!(line.is_empty(), model.is_empty());
        let got = line.iter().map(|(place, &one)| (place, one));
        assert!(got.eq(model.iter().copied()));
        assert!(line
            .iter_mut()
            .map(|one| *one)
            .eq(model.iter().map(|one| one.1)));
        longest = longest.max(line.len());
    }
    assert!(longest > 1000, "it had no more than {longest} members");
}

#[derive(Default)]
struct Ear(Mutex<u32>);

impl Watcher for Ear {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        *self.0.lock().unwrap() += 1;
    }
}

#[test]
fn watchers_are_found_by_what_they_are() {
    let mut random = Random(42);
    let mut watchers = Watchers::new();
    let mut model: Vec<(Arc<dyn Watcher>, PollEvents)> = Vec::new();
    for round in 0..4000 {
        let grows = (round / 200) % 2 == 0;
        if (random.below(4) < 3) == grows || model.is_empty() {
            // One may watch for several things.
            let again = !model.is_empty() && random.below(4) == 0;
            let one = match again {
                true => model[random.below(model.len())].0.clone(),
                false => Arc::new(Ear::default()),
            };
            let events = [PollEvents::IN, PollEvents::OUT][random.below(2)];
            add(&mut watchers, &one, events);
            model.push((one, events));
        } else {
            let one = model[random.below(model.len())].0.clone();
            if random.below(4) == 0 {
                watchers.change(&one, PollEvents::OUT);
                let own = model
                    .iter_mut()
                    .filter(|(it, _)| vfs::same_watcher(it, &one));
                own.for_each(|(_, events)| *events = PollEvents::OUT);
                continue;
            }
            watchers.remove(&one);
            model.retain(|(other, _)| !vfs::same_watcher(other, &one));
        }
        for events in [PollEvents::IN, PollEvents::OUT] {
            let got: Vec<_> = watchers.of(events).map(Arc::as_ptr).collect();
            let want = model.iter().filter(|one| one.1.intersects(events));
            let want: Vec<_> = want.map(|one| Arc::as_ptr(&one.0)).collect();
            assert!(got
                .iter()
                .zip(&want)
                .all(|(a, b)| std::ptr::addr_eq(*a, *b)));
            assert_eq!(got.len(), want.len());
        }
    }
}

/// One that shares its work, and says whether it goes on to do it.
struct Sharer {
    heard: Mutex<u32>,
    goes_on: bool,
}

impl Watcher for Sharer {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        *self.heard.lock().unwrap() += 1;
    }

    fn wake_to_share(self: Arc<Self>, events: PollEvents) -> bool {
        let goes_on = self.goes_on;
        self.wake(events);
        goes_on
    }
}

#[test]
fn one_of_those_that_share_is_enough() {
    let both = PollEvents::IN | PollEvents::OUT;
    let alone = Arc::new(Ear::default());
    let sharers = [false, true, false, true].map(|goes_on| {
        let heard = Mutex::new(0);
        Arc::new(Sharer { heard, goes_on })
    });
    let mut watchers = Watchers::new();
    for sharer in &sharers {
        let sharer: Arc<dyn Watcher> = sharer.clone();
        add(&mut watchers, &sharer, both | PollEvents::SHARED);
    }
    let ear: Arc<dyn Watcher> = alone.clone();
    add(&mut watchers, &ear, both);
    let heard = || sharers.each_ref().map(|one| *one.heard.lock().unwrap());
    watchers.wake(PollEvents::IN);
    assert_eq!(heard(), [1, 1, 0, 0]);
    watchers.wake(PollEvents::OUT);
    assert_eq!(heard(), [2, 2, 0, 0]);
    // Who reads may be another than who writes.
    watchers.wake(both);
    assert_eq!(heard(), [3, 3, 1, 1]);
    assert_eq!(*alone.0.lock().unwrap(), 3);

    assert!(watchers.wake_to_share(PollEvents::IN));
    for sharer in &sharers {
        let sharer: Arc<dyn Watcher> = sharer.clone();
        watchers.remove(&sharer);
    }
    let alone: Arc<dyn Watcher> = alone;
    watchers.remove(&alone);
    assert!(!watchers.wake_to_share(PollEvents::IN));
}
