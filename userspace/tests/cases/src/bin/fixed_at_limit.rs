//! `mmap` with `MAP_FIXED` that fails for too many mappings leaves what was at
//! the address.

use cases::fail;
use cases::identity::expect;
use cases::memory::{
    Region, ENOMEM, MAP_ANONYMOUS, MAP_FIXED, MAP_PRIVATE, MAP_SHARED, PAGE, PROT_RW,
};
use cases::raw::{call, Sys};

const MOST: usize = 100_000;

fn main() {
    let old = Region::anonymous(3, MAP_PRIVATE);
    old.number();
    let mut held = Vec::with_capacity(MOST);
    let error = loop {
        // Neighbours of one kind would become one mapping.
        let sharing = [MAP_PRIVATE, MAP_SHARED][held.len() % 2];
        match Region::map(1, PROT_RW, MAP_ANONYMOUS | sharing, -1) {
            Ok(region) if held.len() < MOST => held.push(region),
            Ok(_) => fail(format!("{MOST} mappings and no end")),
            Err(errno) => break errno,
        }
    };
    let flags = (MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED) as u64;
    let middle = [
        old.page(1) as u64,
        PAGE as u64,
        PROT_RW as u64,
        flags,
        u64::MAX,
        0,
    ];
    let replaced = call(Sys::mmap, middle);
    // The heap cannot grow here, so this takes no memory.
    let mut there = [0_u8; 3];
    let look = [old.at as u64, (3 * PAGE) as u64, there.as_mut_ptr() as u64];
    let looked = call(Sys::mincore, look);
    let bytes = looked.map(|_| [0, 1, 2].map(|page| old.get(page)));
    held.clear();
    expect(error, ENOMEM, "one mapping too many");
    expect(replaced, Err(ENOMEM), "a fixed one");
    expect(bytes, Ok([1, 2, 3]), "what was there");
}
