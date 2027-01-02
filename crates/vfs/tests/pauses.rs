//! That others run while the table of names lets go of all it has. All tests of
//! a process share the table, so this one is alone.

#[path = "all/common/mod.rs"]
mod common;

use std::sync::atomic::{AtomicUsize, Ordering};

use common::World;

static PAUSES: AtomicUsize = AtomicUsize::new(0);

#[test]
fn others_run_while_all_names_go() {
    vfs::init_names(1 << 20);
    vfs::set_pause(|| {
        PAUSES.fetch_add(1, Ordering::Relaxed);
    });
    let world = World::new();
    world.vfs.forget_dentries();
    let buckets = vfs::name_buckets();
    assert!(buckets > 1000);
    assert_eq!(PAUSES.load(Ordering::Relaxed), buckets.div_ceil(64));
}
