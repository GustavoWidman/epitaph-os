//! Threads that sleep for a lock of the VFS and are woken as the kernel's
//! tasks are: under a lock that wakers take too.

use std::cell::Cell;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::thread::{self, JoinHandle, Thread};
use std::time::{Duration, Instant};

use vfs::{set_sleep, Sleep};

/// Far longer than any test takes in which nobody sleeps on for good.
pub const PATIENCE: Duration = Duration::from_secs(60);

struct Sleeper {
    address: usize,
    thread: Thread,
    woken: Arc<AtomicBool>,
}

static SLEEPERS: Mutex<Vec<Sleeper>> = Mutex::new(Vec::new());

thread_local! {
    /// Set once the thread is killed.
    static KILLED: Cell<Option<&'static AtomicBool>> = const { Cell::new(None) };
}

fn is_killed() -> bool {
    KILLED
        .get()
        .is_some_and(|killed| killed.load(Ordering::SeqCst))
}

fn wait(word: &AtomicU32, value: u32, killable: bool) -> bool {
    let woken = Arc::new(AtomicBool::new(false));
    {
        let mut sleepers = SLEEPERS.lock().unwrap();
        if word.load(Ordering::Relaxed) != value {
            return false;
        }
        sleepers.push(Sleeper {
            address: word.as_ptr() as usize,
            thread: thread::current(),
            woken: woken.clone(),
        });
    }
    while !woken.load(Ordering::Acquire) && !(killable && is_killed()) {
        thread::park();
    }
    let mut sleepers = SLEEPERS.lock().unwrap();
    sleepers.retain(|sleeper| !Arc::ptr_eq(&sleeper.woken, &woken));
    killable && is_killed()
}

fn wake(address: usize) {
    let mut sleepers = SLEEPERS.lock().unwrap();
    let first = sleepers.iter().position(|it| it.address == address);
    if let Some(first) = first {
        let sleeper = sleepers.remove(first);
        sleeper.woken.store(true, Ordering::Release);
        sleeper.thread.unpark();
    }
}

pub fn sleep_as_tasks_do() {
    static SET: Once = Once::new();
    SET.call_once(|| set_sleep(Sleep { wait, wake }));
}

/// How many threads sleep for a word at one of the addresses in `place`.
pub fn sleepers_at(place: Range<usize>) -> usize {
    let sleepers = SLEEPERS.lock().unwrap();
    let here = sleepers.iter().filter(|it| place.contains(&it.address));
    here.count()
}

pub fn until(done: impl Fn() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < PATIENCE, "not in time");
        thread::yield_now();
    }
}

/// A thread that can be killed as a task is.
pub struct Killable<T> {
    killed: &'static AtomicBool,
    thread: JoinHandle<T>,
}

impl<T: Send + 'static> Killable<T> {
    pub fn spawn(body: impl FnOnce() -> T + Send + 'static) -> Killable<T> {
        let killed: &'static AtomicBool = Box::leak(Box::default());
        let thread = thread::spawn(move || {
            KILLED.set(Some(killed));
            body()
        });
        Killable { killed, thread }
    }

    pub fn kill(&self) {
        self.kill_and(|| ());
    }

    /// Kills it and does `then` before it can notice in its sleep.
    pub fn kill_and(&self, then: impl FnOnce()) {
        self.killed.store(true, Ordering::SeqCst);
        then();
        self.thread.thread().unpark();
    }

    pub fn is_asleep(&self) -> bool {
        let id = self.thread.thread().id();
        let sleepers = SLEEPERS.lock().unwrap();
        sleepers.iter().any(|it| it.thread.id() == id)
    }

    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    pub fn join(self) -> T {
        until(|| self.is_finished());
        self.thread.join().unwrap()
    }
}
