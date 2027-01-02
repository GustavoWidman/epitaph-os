//! What the table of connections still takes once most of them are gone.

#[path = "all/common/mod.rs"]
mod common;

use std::{
    alloc::{GlobalAlloc, Layout, System},
    net::Ipv4Addr,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use common::{datagram, expression, hook, packet, Batch, World, ACCEPT, INSIDE, OUTSIDE};
use filter::{
    conntrack::settings::Setting,
    context::{family, Host},
    wire::Put,
};

struct Counting;

static TAKEN: AtomicUsize = AtomicUsize::new(0);

// SAFETY: all of it is the system's.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        TAKEN.fetch_add(layout.size(), Relaxed);
        // SAFETY: as the caller's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        TAKEN.fetch_sub(layout.size(), Relaxed);
        // SAFETY: as the caller's.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn a_table_gets_smaller_as_connections_go() {
    const MANY: u32 = 50_000;
    let mut world = World::new();
    world.space.settings.set(Setting::Max, u32::MAX);
    let mut batch = Batch::new(family::IPV4);
    let state = expression("ct", |out| {
        out.be32(1, 1);
        out.be32(2, 0);
    });
    batch
        .table()
        .base("f", "filter", (hook::FORWARD, 0), ACCEPT)
        .rule("f", &[state]);
    world.load(&batch.end());
    let connect = |number: u32| {
        let from = Ipv4Addr::from_bits(0x0a00_0000 + number).into();
        let bytes = packet(from, [192, 0, 2, 5].into(), 17, &[0; 8], 6);
        world.forward(&mut datagram(bytes), &INSIDE, &OUTSIDE);
    };
    // One in each part of the table makes the least there is.
    (0..2_000).for_each(connect);
    world.space.forget(world.machine.now(), |_| true);
    let before = TAKEN.load(Relaxed);
    (0..MANY).for_each(connect);
    assert_eq!(world.space.count(), MANY as usize);
    world.space.forget(world.machine.now(), |_| true);
    let more = TAKEN.load(Relaxed).saturating_sub(before);
    assert!(more < 64 << 10, "{more} bytes are kept for nothing");
}
