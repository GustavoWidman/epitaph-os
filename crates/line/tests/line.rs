//! [`Line`] against a plain vector.

use std::{
    pin::Pin,
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    thread,
};

use line::{Line, Place};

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

fn places<T>(count: usize) -> Vec<Pin<Box<Place<T>>>> {
    (0..count).map(|_| Box::pin(Place::new())).collect()
}

#[test]
fn members_leave_from_anywhere() {
    const PLACES: usize = 300;
    // An interpreter that looks for undefined behaviour takes its time.
    let rounds = if cfg!(miri) { 2000 } else { 60_000 };
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let places = places(PLACES);
    let mut free: Vec<usize> = (0..PLACES).collect();
    let mut line = Line::new();
    // The number of each member and its place.
    let mut model: Vec<(u64, usize)> = Vec::new();
    let mut longest = 0;
    for round in 0..rounds {
        // Fills all places and empties them, again and again.
        let grows = (round / 1000) % 2 == 0;
        match random.below(8) {
            0 => {
                let most = random.below(4);
                let part = random.below(7) as u64;
                let mut got = Vec::new();
                let count = line.extract(most as u32, |one| one % 7 == part, |one| got.push(one));
                let meant = model.iter().filter(|(one, _)| one % 7 == part);
                let want: Vec<(u64, usize)> = meant.take(most).copied().collect();
                assert_eq!(count as usize, want.len());
                assert!(got.iter().eq(want.iter().map(|(one, _)| one)));
                free.extend(want.iter().map(|(_, place)| place));
                model.retain(|one| !want.contains(one));
            }
            1 => {
                let first = (!model.is_empty()).then(|| model.remove(0));
                assert_eq!(line.take_first(), first.map(|(one, _)| one));
                free.extend(first.map(|(_, place)| place));
            }
            choice if ((choice < 7) == grows || model.is_empty()) && !free.is_empty() => {
                let place = free.swap_remove(random.below(free.len()));
                line.push(places[place].as_ref(), round);
                model.push((round, place));
            }
            _ if !model.is_empty() => {
                let (one, place) = model.remove(random.below(model.len()));
                assert_eq!(line.remove(places[place].as_ref()), Some(one));
                assert_eq!(line.remove(places[place].as_ref()), None);
                free.push(place);
            }
            _ => {}
        }
        assert_eq!(line.len(), model.len());
        assert_eq!(line.is_empty(), model.is_empty());
        assert!(line.iter().eq(model.iter().map(|(one, _)| one)));
        assert!(line
            .iter_mut()
            .map(|one| *one)
            .eq(model.iter().map(|(one, _)| *one)));
        longest = longest.max(line.len());
    }
    assert!(longest > PLACES / 2, "it had no more than {longest}");
}

#[test]
fn a_member_goes_on_in_another_line() {
    let places = places(6);
    let (mut from, mut to) = (Line::new(), Line::new());
    for (number, place) in places.iter().enumerate() {
        from.push(place.as_ref(), number);
    }
    let moved = from.extract(
        2,
        |number| number % 2 == 1,
        |number| to.push(places[number].as_ref(), number),
    );
    assert_eq!(moved, 2);
    // Each knows which line it is in.
    assert_eq!(from.remove(places[3].as_ref()), None);
    assert_eq!(to.remove(places[0].as_ref()), None);
    assert!(from.iter().eq(&[0, 2, 4, 5]));
    assert!(to.iter().eq(&[1, 3]));
    assert_eq!(to.remove(places[3].as_ref()), Some(3));
    assert_eq!(from.remove(places[5].as_ref()), Some(5));
}

/// Members go along with a line that is moved, and one that comes to where it
/// was has none of them.
#[test]
fn members_stay_with_a_line_that_moves() {
    let places = places(6);
    let mut line = Line::new();
    for (number, place) in places[..4].iter().enumerate() {
        line.push(place.as_ref(), number);
    }
    let mut moved = std::mem::take(&mut line);
    for left in &places {
        assert_eq!(line.remove(left.as_ref()), None);
    }
    for (number, place) in places.iter().enumerate().skip(4) {
        line.push(place.as_ref(), number);
    }
    // The first, one from the middle and the last.
    for left in [0, 2, 3] {
        assert_eq!(line.remove(places[left].as_ref()), None);
        assert_eq!(moved.remove(places[left].as_ref()), Some(left));
    }
    assert_eq!((line.len(), moved.len()), (2, 1));
    std::mem::swap(&mut line, &mut moved);
    assert_eq!(line.remove(places[5].as_ref()), None);
    assert!(line.iter().eq(&[1]));
    assert!(moved.iter().eq(&[4, 5]));
    // Nor does one that has had none say of a free place that it is there.
    assert_eq!(Line::<usize>::new().remove(places[0].as_ref()), None);
}

#[test]
fn the_places_of_a_line_that_ends_are_free() {
    let one = Arc::new(());
    let places = places(3);
    let mut line = Line::new();
    for place in &places {
        line.push(place.as_ref(), one.clone());
    }
    drop(line);
    assert_eq!(Arc::strong_count(&one), 1);
    let mut line = Line::new();
    line.push(places[1].as_ref(), one.clone());
    assert_eq!(line.len(), 1);
    drop(line);
}

/// What a member is part of may have its place, and end with it.
#[test]
fn a_member_may_have_its_own_place() {
    struct Task {
        place: Place<Arc<Task>>,
        ends: Arc<()>,
    }
    fn place(task: &Arc<Task>) -> Pin<&Place<Arc<Task>>> {
        // SAFETY: nothing here moves a task out of its `Arc`.
        unsafe { Pin::new_unchecked(&task.place) }
    }
    let ends = Arc::new(());
    let mut line = Line::new();
    for _ in 0..4 {
        let task = Arc::new(Task {
            place: Place::new(),
            ends: ends.clone(),
        });
        line.push(place(&task), task.clone());
    }
    assert_eq!(Arc::strong_count(&ends), 5);
    let first = line.take_first().unwrap();
    assert_eq!(Arc::strong_count(&first.ends), 5);
    drop(first);
    assert_eq!(line.extract(1, |_| true, drop), 1);
    assert_eq!(Arc::strong_count(&ends), 3);
    drop(line);
    assert_eq!(Arc::strong_count(&ends), 1);
}

#[test]
#[should_panic(expected = "a place is in one line, and once")]
fn a_place_is_in_one_line() {
    let place = Box::pin(Place::new());
    let mut line = Line::new();
    line.push(place.as_ref(), 1);
    line.push(place.as_ref(), 2);
}

/// Waiters come with places on their stacks and leave, woken or not, while a
/// waker is reading their entries or has just taken them out.
#[test]
fn waiters_leave_while_they_are_woken() {
    struct Task {
        wakes: AtomicUsize,
        number: usize,
    }
    const WAITERS: usize = 3;
    let rounds = if cfg!(miri) { 12 } else { 20_000 };
    let line: Mutex<Line<Arc<Task>>> = Mutex::new(Line::new());
    let left = AtomicUsize::new(WAITERS);
    thread::scope(|scope| {
        for number in 0..WAITERS {
            let (line, left) = (&line, &left);
            scope.spawn(move || {
                for round in 0..rounds {
                    let task = Arc::new(Task {
                        wakes: AtomicUsize::new(0),
                        number,
                    });
                    let place = std::pin::pin!(Place::new());
                    let place = place.as_ref();
                    line.lock().unwrap().push(place, task.clone());
                    // One waits to be woken, and others give up at any time.
                    while round % 3 == 0 && task.wakes.load(Ordering::Relaxed) == 0 {
                        thread::yield_now();
                    }
                    // Without the lock if a waker took it out.
                    if !place.is_free() {
                        let own = line.lock().unwrap().remove(place);
                        assert!(own.is_none_or(|own| own.number == number));
                    }
                    assert!(place.is_free());
                }
                left.fetch_sub(1, Ordering::Relaxed);
            });
        }
        let wake = |task: &Task| {
            task.wakes.fetch_add(1, Ordering::Relaxed);
        };
        for takes_out in [true, false] {
            let (line, left) = (&line, &left);
            scope.spawn(move || {
                while left.load(Ordering::Relaxed) > 0 {
                    if takes_out {
                        let first = line.lock().unwrap().take_first();
                        // The waiter may be gone by now, with its stack.
                        first.inspect(|task| wake(task));
                    } else {
                        line.lock().unwrap().iter().for_each(|task| wake(task));
                    }
                    thread::yield_now();
                }
            });
        }
    });
    assert!(line.lock().unwrap().is_empty());
}

/// Nothing goes on once a line leads to where a place was, not even what
/// catches a panic.
#[test]
#[cfg_attr(miri, ignore = "starts a process")]
fn nothing_goes_on_without_a_place() {
    const ASKED: &str = "LINE_LOSES_A_PLACE";
    let name = "nothing_goes_on_without_a_place";
    if std::env::var_os(ASKED).is_none() {
        let me = std::env::current_exe().unwrap();
        let mut again = Command::new(me);
        let ended = again.args(["--exact", name]).env(ASKED, "1").output();
        let ended = ended.unwrap();
        assert_eq!(ended.status.code(), None, "it went on: {ended:?}");
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        let mut line = Line::new();
        let place = Box::pin(Place::new());
        line.push(place.as_ref(), 1);
        drop(place);
    });
    std::process::exit(0);
}
