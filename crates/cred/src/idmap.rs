//! The maps between the ids of a user namespace and those of its parent.

use alloc::vec::Vec;

use abi::Errno;

use crate::Result;

/// `UID_GID_MAP_MAX_EXTENTS`.
pub(crate) const MAX_EXTENTS: usize = 340;

/// `count` ids from `inside` on that stand for as many from `outside` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub inside: u32,
    pub outside: u32,
    pub count: u32,
}

impl Extent {
    /// Every id there is, as itself.
    pub const ALL: Extent = Extent {
        inside: 0,
        outside: 0,
        count: u32::MAX,
    };

    /// `EINVAL` unless the line is three numbers that name at least one id
    /// and none past the last one.
    fn parse(line: &[u8]) -> Result<Extent> {
        let mut fields = line
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|field| !field.is_empty())
            .map(number);
        let mut next = || fields.next().flatten().ok_or(Errno::EINVAL);
        let extent = Extent {
            inside: next()?,
            outside: next()?,
            count: next()?,
        };
        let fits = |first: u32| {
            first != u32::MAX
                && first
                    .checked_add(extent.count)
                    .is_some_and(|end| end > first)
        };
        if fields.next().is_some() || !fits(extent.inside) || !fits(extent.outside) {
            return Err(Errno::EINVAL);
        }
        Ok(extent)
    }

    fn overlaps(&self, other: &Extent) -> bool {
        let meet = |a: u32, b: u32| a < b + other.count && b < a + self.count;
        meet(self.inside, other.inside) || meet(self.outside, other.outside)
    }
}

fn number(field: &[u8]) -> Option<u32> {
    if !field.iter().all(u8::is_ascii_digit) {
        return None;
    }
    core::str::from_utf8(field).ok()?.parse().ok()
}

/// `id` moved from a range at `from` to one at `to`, if the range of `count`
/// ids from `id` on lies in it.
fn moved(id: u32, count: u32, from: u32, to: u32, length: u32) -> Option<u32> {
    let offset = id.checked_sub(from)?;
    (u64::from(offset) + u64::from(count) <= u64::from(length)).then(|| to + offset)
}

/// Which ids of the parent the ids of a namespace are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdMap(pub(crate) Vec<Extent>);

impl IdMap {
    /// Reads what a program writes to `uid_map` or `gid_map`: a line for
    /// each extent. `EINVAL` for a map with no line, with too many, or with
    /// two that share an id on either side.
    pub fn parse(text: &[u8]) -> Result<IdMap> {
        let text = text.split(|&byte| byte == 0).next().unwrap_or_default();
        let text = text.strip_suffix(b"\n").unwrap_or(text);
        let mut extents: Vec<Extent> = Vec::new();
        for line in text.split(|&byte| byte == b'\n') {
            let extent = Extent::parse(line)?;
            if extents.len() == MAX_EXTENTS || extents.iter().any(|one| one.overlaps(&extent)) {
                return Err(Errno::EINVAL);
            }
            extents.push(extent);
        }
        Ok(IdMap(extents))
    }

    pub fn extents(&self) -> &[Extent] {
        &self.0
    }

    /// The map with what it maps to seen from further out: `outward` gives
    /// the ids that `count` ids of the parent from one on are there, as one
    /// range. `None` if an extent is no such range.
    pub(crate) fn rebased(mut self, outward: impl Fn(u32, u32) -> Option<u32>) -> Option<IdMap> {
        for extent in &mut self.0 {
            extent.outside = outward(extent.outside, extent.count)?;
        }
        Some(self)
    }

    /// The id outside that `id` stands for, the first of `count`.
    pub(crate) fn outward(&self, id: u32, count: u32) -> Option<u32> {
        self.0
            .iter()
            .find_map(|it| moved(id, count, it.inside, it.outside, it.count))
    }

    /// The id that stands for `id` from outside.
    pub(crate) fn inward(&self, id: u32) -> Option<u32> {
        self.0
            .iter()
            .find_map(|it| moved(id, 1, it.outside, it.inside, it.count))
    }
}
