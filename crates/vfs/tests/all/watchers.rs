//! [`Watchers`] against a plain vector.

use std::{
    pin::Pin,
    sync::{Arc, Mutex},
};

use vfs::{PollEvents, WatchPlace, Watcher, Watchers};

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

#[derive(Default)]
struct Ear(Mutex<u32>);

impl Watcher for Ear {
    fn wake(self: Arc<Self>, _events: PollEvents) {
        *self.0.lock().unwrap() += 1;
    }
}

struct Member {
    place: Pin<Box<WatchPlace>>,
    watcher: Arc<dyn Watcher>,
    events: PollEvents,
}

#[test]
fn watchers_are_found_by_their_places() {
    let mut random = Random(42);
    // Those that are left in it go after it.
    let mut model: Vec<Member> = Vec::new();
    let mut watchers = Watchers::new();
    for round in 0..4000 {
        let grows = (round / 200) % 2 == 0;
        let events = [PollEvents::IN, PollEvents::OUT][random.below(2)];
        if (random.below(4) < 3) == grows || model.is_empty() {
            // One may watch for several things.
            let again = !model.is_empty() && random.below(4) == 0;
            let watcher = match again {
                true => model[random.below(model.len())].watcher.clone(),
                false => Arc::new(Ear::default()),
            };
            let place = Box::pin(WatchPlace::new());
            watchers.add(place.as_ref(), watcher.clone(), events);
            model.push(Member {
                place,
                watcher,
                events,
            });
        } else {
            let mut one = model.remove(random.below(model.len()));
            if random.below(3) == 0 {
                // Asks for something else, and is behind the others then.
                watchers.add(one.place.as_ref(), one.watcher.clone(), events);
                one.events = events;
                model.push(one);
            } else {
                let left = watchers.remove(one.place.as_ref()).unwrap();
                assert!(vfs::same_watcher(&left, &one.watcher));
                assert!(watchers.remove(one.place.as_ref()).is_none());
            }
        }
        assert_eq!(watchers.len(), model.len());
        for events in [PollEvents::IN, PollEvents::OUT] {
            let got: Vec<_> = watchers.of(events).map(Arc::as_ptr).collect();
            let want = model.iter().filter(|one| one.events.intersects(events));
            let want: Vec<_> = want.map(|one| Arc::as_ptr(&one.watcher)).collect();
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
    let places: [_; 5] = std::array::from_fn(|_| Box::pin(WatchPlace::new()));
    let mut watchers = Watchers::new();
    for (place, sharer) in places.iter().zip(&sharers) {
        watchers.add(place.as_ref(), sharer.clone(), both | PollEvents::SHARED);
    }
    watchers.add(places[4].as_ref(), alone.clone(), both);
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
    for place in &places {
        assert!(watchers.remove(place.as_ref()).is_some());
    }
    assert!(!watchers.wake_to_share(PollEvents::IN));
}
