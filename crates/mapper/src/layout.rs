//! Which target of a table a sector belongs to.

use alloc::vec::Vec;

use abi::Errno;

/// The sectors of one target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub start: u64,
    pub sectors: u64,
}

/// The targets of a table, one after the other from the first sector on.
#[derive(Debug)]
pub struct Layout<T> {
    /// Where each ends.
    targets: Vec<(u64, T)>,
}

impl<T> Default for Layout<T> {
    fn default() -> Self {
        Layout {
            targets: Vec::new(),
        }
    }
}

impl<T> Layout<T> {
    /// The most sectors a device may have, so that its bytes fit in a file
    /// offset.
    const MOST: u64 = i64::MAX as u64 / crate::SECTOR;

    pub fn sectors(&self) -> u64 {
        self.targets.last().map_or(0, |(end, _)| *end)
    }

    /// Adds `target` at the end, which `extent` must go on from: `EINVAL`
    /// for a gap, an overlap or no sectors.
    pub fn push(&mut self, extent: Extent, target: T) -> Result<(), Errno> {
        self.check(extent)?;
        self.targets.push((extent.start + extent.sectors, target));
        Ok(())
    }

    /// Whether [`Layout::push`] would take a target of `extent`.
    pub fn check(&self, extent: Extent) -> Result<(), Errno> {
        let end = extent.start.checked_add(extent.sectors);
        let fits = end.is_some_and(|end| end <= Self::MOST);
        match extent.start == self.sectors() && extent.sectors != 0 && fits {
            true => Ok(()),
            false => Err(Errno::EINVAL),
        }
    }

    pub fn len(&self) -> usize {
        self.targets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.targets.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (Extent, &T)> {
        let mut start = 0;
        self.targets.iter().map(move |(end, target)| {
            let extent = Extent {
                start,
                sectors: end - start,
            };
            start = *end;
            (extent, target)
        })
    }

    /// The target of `sector` and the sectors that are its own.
    pub fn find(&self, sector: u64) -> Option<(Extent, &T)> {
        let at = self.targets.partition_point(|(end, _)| *end <= sector);
        let (end, target) = self.targets.get(at)?;
        let start = at.checked_sub(1).map_or(0, |before| self.targets[before].0);
        let extent = Extent {
            start,
            sectors: end - start,
        };
        Some((extent, target))
    }
}
