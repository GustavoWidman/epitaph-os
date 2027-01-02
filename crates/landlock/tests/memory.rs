//! What rules take of memory, and what becomes of them when there is none.

#[path = "all/common/mod.rs"]
mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::ptr::null_mut;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};

use abi::Errno;
use common::*;
use landlock::{Anchor, Domain, Handled, Net, Object, Ruleset, MAX_LAYERS};

const BIND: Net = Net::LANDLOCK_ACCESS_NET_BIND_TCP;

/// How many more allocations of a page or so may succeed on this thread.
struct Short;

thread_local! {
    static LEFT: Cell<usize> = const { Cell::new(usize::MAX) };
}

// SAFETY: every block comes from the system's allocator and goes back there.
unsafe impl GlobalAlloc for Short {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() > 1024 {
            let left = LEFT.get();
            if left == 0 {
                return null_mut();
            }
            LEFT.set(left - 1);
        }
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Short = Short;

/// Every port once, in no order.
fn ports() -> impl Iterator<Item = u16> {
    (0..=u16::MAX).map(|at| at.wrapping_mul(40503))
}

fn both(charge: fn(*const u8)) -> Ruleset {
    let handled = Handled {
        fs: READ | WRITE,
        net: BIND,
        ..Handled::default()
    };
    Ruleset::new(handled, charge).unwrap()
}

fn file(number: u16) -> Object {
    Object(number.into(), 7)
}

#[test]
fn every_rule_is_found_again() {
    let orders: [&mut dyn Iterator<Item = u16>; 3] =
        [&mut ports(), &mut (0..=u16::MAX), &mut (0..=u16::MAX).rev()];
    for order in orders {
        let mut rules = both(free);
        for number in order.filter(|number| number % 3 != 0) {
            rules.allow_port(number.into(), BIND).unwrap();
            let pin = pin();
            rules.allow_beneath(file(number), true, pin, READ).unwrap();
        }
        let domain = Domain::enter(None, &rules).unwrap();
        for number in 0..=u16::MAX {
            let has = number % 3 != 0;
            assert_eq!(domain.allows_port(BIND, number), has, "port {number}");
            let allowed = domain.allowed(READ | WRITE, [file(number)]);
            assert_eq!(allowed.contains(READ), has, "file {number}");
            assert!(!allowed.contains(WRITE));
        }
    }
}

#[test]
fn layers_share_their_rules() {
    static PAGES: AtomicUsize = AtomicUsize::new(0);
    let mut rules = both(|_| {
        PAGES.fetch_add(1, Ordering::Relaxed);
    });
    for port in 0..40_000 {
        rules.allow_port(port, BIND).unwrap();
    }
    let pages = PAGES.load(Ordering::Relaxed);
    assert!((100..200).contains(&pages), "{pages} pages");
    let mut domain = Domain::enter(None, &rules).unwrap();
    for _ in 1..MAX_LAYERS {
        domain = Domain::enter(Some(&domain), &rules).unwrap();
    }
    assert_eq!(PAGES.load(Ordering::Relaxed), pages);

    rules.allow_port(50_000, BIND).unwrap();
    let more = PAGES.load(Ordering::Relaxed) - pages;
    assert!(more <= 2, "{more} pages for one rule");
    assert!(
        !domain.allows_port(BIND, 50_000),
        "the layers are as before"
    );
    let inner = Domain::enter(None, &rules).unwrap();
    assert!(inner.allows_port(BIND, 50_000) && inner.allows_port(BIND, 0));
}

#[test]
fn no_memory_is_an_error() {
    let mut rules = both(free);
    let mut allowed = Vec::new();
    let mut failed = 0;
    for (at, port) in ports().enumerate() {
        if at == 20_000 {
            break;
        }
        // Keeps the pages shared, so that each has to be copied again.
        let _domain = (at % 64 == 0).then(|| Domain::enter(None, &rules).unwrap());
        LEFT.set(at % 3);
        let result = rules.allow_port(port.into(), BIND);
        LEFT.set(usize::MAX);
        match result {
            Ok(()) => allowed.push(port),
            Err(err) => {
                assert_eq!(err, Errno::ENOMEM);
                failed += 1;
            }
        }
    }
    assert!(failed > 0);
    let domain = Domain::enter(None, &rules).unwrap();
    let mut has = vec![false; 1 << 16];
    allowed
        .iter()
        .for_each(|&port| has[usize::from(port)] = true);
    for port in 0..=u16::MAX {
        let allows = domain.allows_port(BIND, port);
        assert_eq!(allows, has[usize::from(port)], "port {port}");
    }
}

#[test]
fn a_file_that_is_gone_has_no_rule() {
    struct Mounted(AtomicBool);
    impl Anchor for Mounted {
        fn stands(&self) -> bool {
            self.0.load(Ordering::Relaxed)
        }
    }
    let mounted = Arc::new(Mounted(AtomicBool::new(true)));
    let mut rules = both(free);
    rules
        .allow_beneath(file(1), true, mounted.clone(), READ | WRITE)
        .unwrap();
    let domain = Domain::enter(None, &rules).unwrap();
    assert_eq!(domain.allowed(READ, [file(1)]), READ);
    mounted.0.store(false, Ordering::Relaxed);
    assert_eq!(domain.allowed(READ, [file(1)]), READ & !READ);
    // Another file that goes by the name has a rule of its own.
    rules.allow_beneath(file(1), true, pin(), READ).unwrap();
    let domain = Domain::enter(None, &rules).unwrap();
    assert_eq!(domain.allowed(READ | WRITE, [file(1)]), READ);
}
