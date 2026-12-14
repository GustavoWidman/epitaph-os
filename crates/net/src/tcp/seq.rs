//! Sequence numbers, compared modulo 2^32 as RFC 9293 section 3.4 does.

use core::{
    cmp::Ordering,
    ops::{Add, Sub},
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Seq(pub u32);

impl Seq {
    /// `self - other` as a signed distance.
    pub fn diff(self, other: Seq) -> i32 {
        self.0.wrapping_sub(other.0) as i32
    }

    /// Bytes from `earlier` up to `self`, zero if `self` is not after it.
    pub fn since(self, earlier: Seq) -> usize {
        self.diff(earlier).max(0) as usize
    }

    pub fn max(self, other: Seq) -> Seq {
        if self >= other {
            self
        } else {
            other
        }
    }

    pub fn min(self, other: Seq) -> Seq {
        if self <= other {
            self
        } else {
            other
        }
    }
}

impl PartialOrd for Seq {
    fn partial_cmp(&self, other: &Seq) -> Option<Ordering> {
        Some(self.diff(*other).cmp(&0))
    }
}

impl Add<usize> for Seq {
    type Output = Seq;

    fn add(self, count: usize) -> Seq {
        Seq(self.0.wrapping_add(count as u32))
    }
}

impl Sub<usize> for Seq {
    type Output = Seq;

    fn sub(self, count: usize) -> Seq {
        Seq(self.0.wrapping_sub(count as u32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps() {
        let near_end = Seq(u32::MAX - 10);
        let past = near_end + 20;
        assert_eq!(past, Seq(9));
        assert!(past > near_end);
        assert!(near_end < past);
        assert_eq!(past.since(near_end), 20);
        assert_eq!(near_end.since(past), 0);
        assert_eq!(past.max(near_end), past);
    }
}
