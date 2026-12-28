//! What the machine's memory is used for, in one line that the kernel prints
//! when it stops while it is short of memory. It takes no memory itself and
//! waits for no lock.

use core::fmt;

use super::{
    cache, frame, heap,
    tally::{self, Use},
};
use crate::cgroup::memory::{self, Kind};

/// Prints as the pages for each use.
pub(crate) struct Report;

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Epitaph memory")?;
        match frame::free_blocks() {
            Some(free) => {
                write!(f, " free={} low={}", free.pages, free.low)?;
                for (order, count) in free.blocks.iter().flatten().enumerate() {
                    let before = if order == 0 { " blocks=" } else { "," };
                    write!(f, "{before}{count}")?;
                }
            }
            None => f.write_str(" free=unknown")?,
        }
        write!(
            f,
            " cpus={} programs={} files={} shared={} tables={} stacks={} buffers={} slabs={}",
            cache::cached_frames(),
            memory::in_use(Kind::Private),
            memory::in_use(Kind::File),
            memory::in_use(Kind::Shared),
            tally::pages(Use::Tables),
            tally::pages(Use::Stacks),
            tally::pages(Use::Buffers),
            tally::pages(Use::Slabs),
        )?;
        heap::slab_pages()
            .filter(|(_, pages)| *pages > 0)
            .try_for_each(|(size, pages)| write!(f, " slabs_{size}={pages}"))
    }
}
