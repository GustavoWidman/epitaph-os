//! The times that a change gives a file.

/// What the node of a file knows of its times beside the inode.
///
/// Changes take the time of a clock that steps, so that several writes in one
/// step leave the inode as the first left it, and need not store it again.
/// A program that looked at a file is to see that it changed since, so
/// a change after that gets a later `ctime` than the one that was shown.
#[derive(Debug)]
pub struct Times<T> {
    /// When data was last written, until the inode has it.
    pub written: Option<T>,
    /// The `ctime` that a program saw last.
    shown: Option<T>,
}

impl<T: Copy + Ord> Times<T> {
    /// Of a file that is new, which nobody has looked at.
    pub fn of_new() -> Self {
        Self {
            written: None,
            shown: None,
        }
    }

    /// Of a file with `ctime` that programs may have looked at.
    pub fn of_known(ctime: T) -> Self {
        Self {
            written: None,
            shown: Some(ctime),
        }
    }

    /// The `mtime` and `ctime` of a file whose inode has `stored`.
    pub fn of(&self, (mtime, ctime): (T, T)) -> (T, T) {
        match self.written {
            Some(written) => (written, written.max(ctime)),
            None => (mtime, ctime),
        }
    }

    /// Notes that a program sees `ctime`.
    pub fn show(&mut self, ctime: T) {
        self.shown = Some(ctime);
    }

    /// Whether a change at `time` could be missed.
    pub fn hides(&self, time: T) -> bool {
        self.shown.is_some_and(|shown| time <= shown)
    }

    /// Data was written at `step`, or at a time that `later` gives if a
    /// program could miss that. Returns whether that is another time than the
    /// file had, whose inode has `stored`.
    #[inline(always)]
    pub fn write(&mut self, stored: (T, T), step: T, later: impl FnOnce() -> T) -> bool {
        let time = match self.hides(step) {
            true => later(),
            false => step,
        };
        let (mtime, ctime) = self.of(stored);
        if mtime == time && ctime >= time {
            return false;
        }
        self.written = Some(time);
        true
    }

    /// Forgets the time `stored`, which the inode has, unless a write set
    /// another since.
    pub fn stored(&mut self, stored: Option<T>) {
        if self.written == stored {
            self.written = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn never() -> u32 {
        panic!("nobody looked")
    }

    #[test]
    fn writes_in_one_step_leave_the_inode_alone() {
        let mut times = Times::of_new();
        assert!(times.write((10, 10), 20, never));
        assert_eq!(times.of((10, 10)), (20, 20));
        assert!(!times.write((10, 10), 20, never));
        times.stored(Some(20));
        assert_eq!(times.written, None);
        assert!(!times.write((20, 20), 20, never), "the inode has it");
        assert!(times.write((20, 20), 30, never));
    }

    #[test]
    fn a_write_after_a_look_shows() {
        let mut times = Times::of_new();
        times.write((10, 10), 20, never);
        times.show(20);
        assert!(times.write((10, 10), 20, || 23));
        assert_eq!(times.of((10, 10)), (23, 23));
        // The steps go on from there.
        assert!(!times.write((10, 10), 23, never));
        times.show(23);
        assert!(times.write((10, 10), 30, never), "a new step does");
    }

    #[test]
    fn a_file_read_from_the_disk_may_have_been_looked_at() {
        let mut times = Times::of_known(20);
        assert!(times.hides(20));
        assert!(!times.hides(21));
        assert!(times.write((20, 20), 20, || 21));
    }

    #[test]
    fn a_write_moves_a_time_that_a_program_set() {
        let mut times = Times::of_new();
        assert!(times.write((90, 20), 20, never), "from the future");
        assert_eq!(times.of((90, 20)), (20, 20));
        // The clock was set back since the inode changed.
        let mut times = Times::of_new();
        assert!(times.write((50, 50), 20, never));
        assert_eq!(times.of((50, 50)), (20, 50));
    }

    #[test]
    fn a_time_set_while_an_older_one_is_stored_stays() {
        let mut times = Times::of_new();
        times.write((10, 10), 20, never);
        times.write((10, 10), 30, never);
        times.stored(Some(20));
        assert_eq!(times.written, Some(30));
    }
}
