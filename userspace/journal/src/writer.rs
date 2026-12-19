//! Publication and durability of a single writer-owned file. No historical
//! file is ever opened for append.

use std::io;
use std::sync::atomic::{fence, Ordering};

use crate::format::{Cursor, Encoder, Error, Layout, STATE};
use unit::manager::Clock;

const OFFLINE: u8 = 0;
const ONLINE: u8 = 1;

/// Storage starts empty. Growth supplies zeroed, eight-byte aligned space
/// without changing any previously written bytes.
pub trait Storage {
    fn bytes(&self) -> &[u8];
    fn bytes_mut(&mut self) -> &mut [u8];
    fn grow(&mut self, size: usize) -> io::Result<()>;
    fn reserve(&mut self, _required: usize, preferred: usize) -> io::Result<()> {
        self.grow(preferred)
    }
    fn sync(&self) -> io::Result<()>;
    /// After installation the file's access policy is fixed. State and
    /// index fences need the contents and any metadata needed to read them.
    fn sync_data(&self) -> io::Result<()> {
        self.sync()
    }
    fn notify(&self) -> io::Result<()>;
}

#[derive(Debug)]
pub enum WriteError {
    Format(Error),
    Io(io::Error),
}

impl From<io::Error> for WriteError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<Error> for WriteError {
    fn from(error: Error) -> Self {
        Self::Format(error)
    }
}

pub struct Writer<S> {
    pub(crate) storage: S,
    encoder: Encoder,
    failed: bool,
    changed: bool,
}

impl<S: Storage> Writer<S> {
    /// The caller may publish the file once its empty OFFLINE state is durable.
    pub fn new(storage: S, layout: Layout) -> Result<Self, WriteError> {
        Self::prepare(storage, layout, false, |_| Ok(()))
    }

    /// While the name is still private, the header, access policy and
    /// initial state can share a single durability fence. A store creating
    /// a file for a pending append can start ONLINE immediately.
    pub(crate) fn prepare(
        mut storage: S,
        layout: Layout,
        for_append: bool,
        prepare: impl FnOnce(&S) -> io::Result<()>,
    ) -> Result<Self, WriteError> {
        if !storage.bytes().is_empty() {
            return Err(Error::Invalid.into());
        }
        storage.reserve(layout.minimum(), layout.minimum())?;
        layout.initialize(storage.bytes_mut())?;
        if for_append {
            storage.bytes_mut()[STATE] = ONLINE;
        }
        prepare(&storage)?;
        storage.sync()?;
        Ok(Self {
            storage,
            encoder: Encoder::new(layout),
            failed: false,
            changed: false,
        })
    }

    /// Divide a store's hot-field allowance among open files. The on-disk
    /// tables remain authoritative even with a zero allowance.
    pub fn set_cache_budget(&mut self, bytes: usize) {
        self.encoder.set_cache_budget(bytes);
    }

    fn check(&self) -> io::Result<()> {
        if self.failed {
            return Err(io::Error::other("journal publication failed"));
        }
        Ok(())
    }

    fn set_state(&mut self, state: u8) -> io::Result<()> {
        self.storage.bytes_mut()[STATE] = state;
        if let Err(error) = self.storage.sync_data() {
            // Never leave a failed fence looking like a clean checkpoint.
            self.storage.bytes_mut()[STATE] = ONLINE;
            self.failed = true;
            return Err(error);
        }
        Ok(())
    }

    /// A successful append is visible, but not necessarily durable. Space
    /// exhaustion during reservation leaves the previous entry intact.
    pub fn append<'a>(
        &mut self,
        sequence: u64,
        clock: Clock,
        fields: impl IntoIterator<Item = &'a [u8]>,
    ) -> Result<Cursor, WriteError> {
        self.check()?;
        let append = self
            .encoder
            .plan(self.storage.bytes(), sequence, clock, fields)?;
        if self.storage.bytes()[STATE] == OFFLINE {
            self.set_state(ONLINE)?;
        }
        let old = self.storage.bytes().len();
        if append.end() > old {
            let layout = self.encoder.layout();
            let growth = old.min(8 << 20);
            // Keep the header and first extension small for spares and
            // quiet users. Once the file outgrows both, reserve a minimum
            // file's worth of entries beyond the fixed tables. The table
            // size must not eat into that headroom. Storage still limits
            // speculation to available space.
            let preferred = if old > layout.minimum() {
                (old + growth).max(layout.minimum() + crate::policy::MIN_FILE as usize)
            } else {
                old + growth
            };
            let size = preferred
                .max(append.end())
                .next_multiple_of(layout.page_size())
                .min(layout.limit());
            self.storage.reserve(append.end(), size)?;
        }
        #[cfg(all(target_os = "linux", feature = "crash-test"))]
        crate::crash_point("append");
        let cursor = self.encoder.publish(self.storage.bytes_mut(), append)?;
        self.changed = true;
        Ok(cursor)
    }

    /// Wake inotify readers once per batch of published entries.
    pub fn post_change(&mut self) -> io::Result<()> {
        self.check()?;
        if self.changed {
            fence(Ordering::SeqCst);
            self.storage.notify().inspect_err(|_| self.failed = true)?;
            self.changed = false;
        }
        Ok(())
    }

    /// Called after the directory entry of this file is durably archived.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn archive(mut self) -> io::Result<()> {
        self.post_change()?;
        // OFFLINE already fences all entries and indexes. Only the new
        // ARCHIVED state needs to reach disk after the rename.
        if self.storage.bytes()[STATE] == ONLINE {
            self.storage.sync_data()?;
        }
        #[cfg(all(target_os = "linux", feature = "crash-test"))]
        crate::crash_point("archive");
        self.set_state(2)
    }

    /// First make all indexes durable. Only then can the OFFLINE byte
    /// itself be committed. Drop never claims to have synced the file.
    pub fn offline(&mut self) -> io::Result<()> {
        self.post_change()?;
        if self.storage.bytes()[STATE] == ONLINE {
            self.storage
                .sync_data()
                .inspect_err(|_| self.failed = true)?;
            self.set_state(OFFLINE)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use unit::journal::Id;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Event {
        Grow,
        Sync(u8, u64),
        Notify,
    }
    use Event::*;

    #[derive(Default)]
    struct Memory {
        image: Vec<u8>,
        events: RefCell<Vec<Event>>,
        fail: Option<Event>,
        short: bool,
    }

    impl Memory {
        fn event(&self, event: Event) -> io::Result<()> {
            self.events.borrow_mut().push(event);
            if Some(event) == self.fail {
                return Err(io::Error::other("injected error"));
            }
            Ok(())
        }

        fn entries(&self) -> u64 {
            u64::from_le_bytes(self.image[152..160].try_into().unwrap())
        }
    }

    impl Storage for Memory {
        fn bytes(&self) -> &[u8] {
            &self.image
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            &mut self.image
        }

        fn grow(&mut self, size: usize) -> io::Result<()> {
            self.event(Grow)?;
            if !self.short {
                self.image.resize(size, 0);
            }
            Ok(())
        }

        fn sync(&self) -> io::Result<()> {
            self.event(Sync(self.image[STATE], self.entries()))
        }

        fn notify(&self) -> io::Result<()> {
            self.event(Notify)
        }
    }

    fn layout() -> Layout {
        let id = |n| Id::from_bytes([n; 16]).unwrap();
        Layout::new(id(1), id(2), id(3), 1 << 20, 4096).unwrap()
    }

    const CLOCK: Clock = Clock {
        realtime: 1234,
        monotonic: 100,
    };
    const FIELD: &[u8] = b"MESSAGE=test";

    #[test]
    fn idle_preparation_precedes_the_unchanged_rotation_limits() {
        let mut writer = Writer::new(Memory::default(), layout()).unwrap();
        let limit = 1 << 20;
        let now = CLOCK.realtime;
        assert!(!writer.near_rotation(now, 100, limit));
        writer.append(1, CLOCK, [FIELD]).unwrap();
        assert!(!writer.near_rotation(now + 79, 100, limit));
        assert!(writer.near_rotation(now + 80, 100, limit));
        assert!(!writer.needs_rotation(now + 80, 100));
        assert!(writer.needs_rotation(now + 101, 100));
        assert!(!writer.near_rotation(u64::MAX, 0, limit));
        assert!(!writer.needs_rotation(u64::MAX, 0));
        for (at, buckets) in [(208, 2047), (216, 1023)] {
            let max = buckets * 3u64 / 4;
            let original = writer.storage.image[at..at + 8].to_vec();
            let mark = (max * 80).div_ceil(100);
            for used in [mark - 1, mark, max, max + 1] {
                writer.storage.image[at..at + 8].copy_from_slice(&used.to_le_bytes());
                assert_eq!(writer.near_rotation(now, 100, limit), used >= mark);
                assert_eq!(writer.needs_rotation(now, 100), used > max);
                assert_eq!(writer.needs_rotation(u64::MAX, 0), used > max);
            }
            writer.storage.image[at..at + 8].copy_from_slice(&original);
        }
        let large = format!("MESSAGE={}", "x".repeat(850 << 10));
        writer.append(2, CLOCK, [large.as_bytes()]).unwrap();
        assert!(writer.near_rotation(now, 100, limit));
        assert!(!writer.needs_rotation(now, 100));
    }

    #[test]
    fn a_batch_wakes_readers_once_and_each_clean_file_is_marked_online_before_mutation() {
        let mut writer = Writer::new(Memory::default(), layout()).unwrap();
        for i in 1..=2 {
            writer.append(i, CLOCK, [FIELD]).unwrap();
        }
        writer.post_change().unwrap();
        writer.offline().unwrap();
        writer.offline().unwrap();
        writer.append(3, CLOCK, [FIELD]).unwrap();
        writer.offline().unwrap();
        assert_eq!(
            writer.storage.events.into_inner(),
            [
                Grow,
                Sync(OFFLINE, 0),
                Sync(ONLINE, 0),
                Notify,
                Sync(ONLINE, 2),
                Sync(OFFLINE, 2),
                Sync(ONLINE, 2),
                Notify,
                Sync(ONLINE, 3),
                Sync(OFFLINE, 3),
            ]
        );
    }

    #[test]
    fn a_new_active_file_fences_its_access_and_online_header_before_the_first_entry() {
        let mut writer = Writer::prepare(Memory::default(), layout(), true, |storage| {
            assert_eq!(storage.image[STATE], ONLINE);
            assert_eq!(*storage.events.borrow(), [Grow]);
            Ok(())
        })
        .unwrap();
        writer.append(1, CLOCK, [FIELD]).unwrap();
        writer.offline().unwrap();
        assert_eq!(
            writer.storage.events.into_inner(),
            [
                Grow,
                Sync(ONLINE, 0),
                Notify,
                Sync(ONLINE, 1),
                Sync(OFFLINE, 1)
            ]
        );
        let fail = Memory {
            fail: Some(Sync(ONLINE, 0)),
            ..Memory::default()
        };
        assert!(Writer::prepare(fail, layout(), true, |_| Ok(())).is_err());
    }

    #[test]
    fn a_failed_data_or_archive_state_fence_fails_the_close() {
        for fail in [Sync(ONLINE, 1), Sync(2, 1)] {
            let mut writer = Writer::new(Memory::default(), layout()).unwrap();
            writer.append(1, CLOCK, [FIELD]).unwrap();
            writer.storage.fail = Some(fail);
            assert!(writer.archive().is_err());
        }
    }

    #[test]
    fn failed_initialization_or_fence_cannot_be_acknowledged() {
        for fail in [Grow, Sync(OFFLINE, 0)] {
            let storage = Memory {
                fail: Some(fail),
                ..Memory::default()
            };
            assert!(Writer::new(storage, layout()).is_err());
        }
        for fail in [Sync(ONLINE, 0), Notify, Sync(ONLINE, 1), Sync(OFFLINE, 1)] {
            let mut writer = Writer::new(Memory::default(), layout()).unwrap();
            writer.storage.fail = Some(fail);
            let result = writer.append(1, CLOCK, [FIELD]);
            assert_eq!(result.is_err(), fail == Sync(ONLINE, 0));
            assert!(writer.offline().is_err());
            assert_eq!(writer.storage.image[STATE], ONLINE);
            writer.storage.fail = None;
            assert!(writer.offline().is_err());
            assert!(writer.append(2, CLOCK, [FIELD]).is_err());
        }
    }

    #[test]
    fn only_a_repeated_extension_reserves_space_beyond_the_tables() {
        let mut writer = Writer::new(Memory::default(), layout()).unwrap();
        assert_eq!(writer.storage.image.len(), layout().minimum());
        let first = format!("MESSAGE={}", "A".repeat(8192));
        writer.append(1, CLOCK, [first.as_bytes()]).unwrap();
        assert_eq!(writer.storage.image.len(), 2 * layout().minimum());
        let next = format!("MESSAGE={}", "B".repeat(64 << 10));
        writer.append(2, CLOCK, [next.as_bytes()]).unwrap();
        assert_eq!(
            writer.storage.image.len() - layout().minimum(),
            crate::policy::MIN_FILE as usize
        );
    }

    #[test]
    fn failed_or_short_growth_leaves_the_previous_entry_readable() {
        let mut writer = Writer::new(Memory::default(), layout()).unwrap();
        writer.append(1, CLOCK, [FIELD]).unwrap();
        let saved = writer.storage.image.clone();
        let large = format!("MESSAGE={}", "A".repeat(8192));
        for short in [false, true] {
            writer.storage.short = short;
            writer.storage.fail = (!short).then_some(Grow);
            assert!(writer.append(2, CLOCK, [large.as_bytes()]).is_err());
            assert_eq!(writer.storage.image, saved);
        }
        writer.storage.short = false;
        writer.append(2, CLOCK, [large.as_bytes()]).unwrap();
        writer.offline().unwrap();
        assert_eq!(writer.storage.entries(), 2);
    }
}
