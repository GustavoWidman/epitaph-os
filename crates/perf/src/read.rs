//! What a read of an event gives, by its `read_format`.

use abi::Errno;

use crate::Reading;

/// Which values a read gives, and of which events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format(pub u64);

/// What a read says of one event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Value {
    pub count: u64,
    pub id: u64,
    pub lost: u64,
}

impl Format {
    const ENABLED: u64 = 1 << 0;
    const RUNNING: u64 = 1 << 1;
    const ID: u64 = 1 << 2;
    const GROUP: u64 = 1 << 3;
    const LOST: u64 = 1 << 4;
    pub(crate) const KNOWN: u64 = (1 << 5) - 1;

    /// The most bytes that a read gives. A group may have as many events as
    /// that has room for.
    pub const MOST: usize = 16 << 10;

    /// Whether a read gives the whole group.
    pub fn is_of_group(self) -> bool {
        self.0 & Self::GROUP != 0
    }

    fn counts(self, bit: u64) -> usize {
        usize::from(self.0 & bit != 0)
    }

    /// How many bytes a read of `events` events gives.
    pub fn size(self, events: usize) -> usize {
        let of_all = self.counts(Self::GROUP) + self.counts(Self::ENABLED);
        let of_each = 1 + self.counts(Self::ID) + self.counts(Self::LOST);
        8 * (of_all + self.counts(Self::RUNNING) + of_each * events)
    }

    /// Writes what a read gives to the start of `out`, and returns how much.
    /// `times` are those of the first event of the group. `ENOSPC` if `out` has
    /// too little room.
    pub fn write(self, times: Reading, values: &[Value], out: &mut [u8]) -> Result<usize, Errno> {
        let size = self.size(values.len());
        let out = out.get_mut(..size).ok_or(Errno::ENOSPC)?;
        let mut words = out.as_chunks_mut::<8>().0.iter_mut();
        let mut put = |word: u64| {
            let place = words.next().expect("as many words as there is room for");
            *place = word.to_ne_bytes();
        };
        let has = |bit| self.0 & bit != 0;
        // The times come after the number of events of a group, but after the
        // value of a single one.
        let values = values.iter();
        if self.is_of_group() {
            put(values.len() as u64);
        } else {
            put(values.as_slice().first().map_or(0, |value| value.count));
        }
        if has(Self::ENABLED) {
            put(times.enabled);
        }
        if has(Self::RUNNING) {
            put(times.running);
        }
        values.for_each(|value| {
            if self.is_of_group() {
                put(value.count);
            }
            if has(Self::ID) {
                put(value.id);
            }
            if has(Self::LOST) {
                put(value.lost);
            }
        });
        Ok(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use alloc::vec::Vec;

    const TIMES: Reading = Reading {
        count: 0,
        enabled: 100,
        running: 50,
    };

    fn value(number: u64) -> Value {
        Value {
            count: number,
            id: 10 + number,
            lost: 20 + number,
        }
    }

    fn words(format: u64, values: &[Value]) -> Vec<u64> {
        let mut out = [0; 256];
        let len = Format(format).write(TIMES, values, &mut out).unwrap();
        assert_eq!(len, Format(format).size(values.len()));
        let (words, _) = out[..len].as_chunks::<8>();
        words.iter().map(|&word| u64::from_ne_bytes(word)).collect()
    }

    #[test]
    fn one_event_by_every_format() {
        assert_eq!(words(0, &[value(1)]), [1]);
        assert_eq!(words(1, &[value(1)]), [1, 100]);
        assert_eq!(words(2, &[value(1)]), [1, 50]);
        assert_eq!(words(0b10111, &[value(1)]), [1, 100, 50, 11, 21]);
    }

    #[test]
    fn a_group_by_every_format() {
        let group = [value(1), value(2)];
        assert_eq!(words(8, &group), [2, 1, 2]);
        assert_eq!(words(0b1011, &group), [2, 100, 50, 1, 2]);
        assert_eq!(words(0b11111, &group), [2, 100, 50, 1, 11, 21, 2, 12, 22]);
    }

    #[test]
    fn too_little_room_is_an_error() {
        let read = Format(3).write(TIMES, &[value(1)], &mut [0; 23]);
        assert_eq!(read, Err(Errno::ENOSPC));
    }
}
