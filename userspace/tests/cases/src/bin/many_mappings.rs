//! Thousands of mappings of many sizes, made and given back in a random
//! order, whole or a page out of the middle. Each must be new memory that
//! no other mapping has.

use cases::fail;
use cases::memory::{Region, MAP_PRIVATE, MAP_SHARED, PAGE};

const STEPS: u32 = 6000;
const MOST_PAGES: u64 = 40;

struct Random(u64);

impl Random {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// A mapping whose first and last page hold its mark.
struct Marked {
    region: Region,
    mark: u32,
}

impl Marked {
    fn places(&self) -> [*mut u32; 2] {
        [0, self.region.pages - 1].map(|page| self.region.page(page).cast())
    }

    fn check(&self) {
        // SAFETY: the pages are mapped.
        let found = self.places().map(|place| unsafe { place.read_volatile() });
        if found != [self.mark; 2] {
            let pages = self.region.pages;
            fail(format!("{} of {pages} pages holds {found:?}", self.mark));
        }
    }
}

fn mark(region: Region, mark: u32) -> Marked {
    let marked = Marked { region, mark };
    // SAFETY: as in `check`.
    marked
        .places()
        .iter()
        .for_each(|place| unsafe { place.write_volatile(mark) });
    marked
}

fn main() {
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut held: Vec<Marked> = Vec::new();
    for step in 1..=STEPS {
        let full = u64::from(step) * u64::from(STEPS - step) / u64::from(STEPS);
        if random.below(2) == 0 && held.len() as u64 > full / 2 {
            let at = random.below(held.len() as u64) as usize;
            let old = held.swap_remove(at);
            old.check();
            let pages = old.region.pages;
            if pages >= 3 && random.below(4) == 0 {
                // The rest goes on as two mappings.
                let cut = 1 + random.below(pages as u64 - 2) as usize;
                old.region.unmap(cut..cut + 1);
                let at = old.region.at;
                std::mem::forget(old.region);
                let above = at.wrapping_add((cut + 1) * PAGE);
                for (at, pages) in [(at, cut), (above, pages - cut - 1)] {
                    held.push(mark(Region { at, pages }, step));
                }
            }
            continue;
        }
        // Neighbours of one kind would become one mapping.
        let sharing = [MAP_PRIVATE, MAP_SHARED][random.below(2) as usize];
        let region = Region::anonymous(1 + random.below(MOST_PAGES) as usize, sharing);
        let new = Marked { region, mark: 0 };
        new.check();
        let Marked { region, .. } = new;
        held.push(mark(region, step));
    }
    held.iter().for_each(Marked::check);
}
