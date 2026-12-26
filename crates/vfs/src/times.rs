//! The times that a change gives a file.

/// What the node of a file knows of its times beside the inode.
///
/// Changes take the time of a clock that steps, so that several writes in one
/// step leave the inode as the first left it, and need not store it again.
/// A program that looked at a file is to see that it changed since, so
/// a change after that gets a later `ctime` than the one that was shown.
///
/// The clock gives a `T`, with an `S` that says how long it gives the same.
#[derive(Debug)]
pub struct Times<T, S> {
    /// When data was last written, until the inode has it.
    pub written: Option<T>,
    /// The `ctime` that a program saw last.
    shown: Option<T>,
    /// How long the clock gives the time that `written` had last.
    step: S,
}

impl<T: Copy + Ord, S: Default> Times<T, S> {
    /// Of a file that is new, which nobody has looked at.
    pub fn of_new() -> Self {
        Self {
            written: None,
            shown: None,
            step: S::default(),
        }
    }

    /// Of a file with `ctime` that programs may have looked at.
    pub fn of_known(ctime: T) -> Self {
        Self {
            written: None,
            shown: Some(ctime),
            step: S::default(),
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

    /// Data was written: at the time of the clock's step, as `now` gives it, or
    /// at one that `later` gives if a program could miss that. Returns whether
    /// that is another time than the file had, whose inode has `stored`.
    ///
    /// Many writes come in one step. While a time waits for the inode, and the
    /// clock would give the same as it `lasts`, a write asks for nothing else.
    #[inline(always)]
    pub fn write(
        &mut self,
        stored: impl FnOnce() -> (T, T),
        lasts: impl FnOnce(&S) -> bool,
        now: impl FnOnce() -> (T, S),
        later: impl FnOnce() -> (T, S),
    ) -> bool {
        let same = self.written.filter(|_| lasts(&self.step));
        let (time, step) = match same {
            Some(time) if !self.hides(time) => return false,
            Some(_) => later(),
            None => {
                let now = now();
                match self.hides(now.0) {
                    true => later(),
                    false => now,
                }
            }
        };
        self.step = step;
        // What waits is the `mtime`, and the `ctime` is no earlier than it,
        // whatever becomes of the inode meanwhile.
        let is_there = match self.written {
            Some(written) => written == time,
            None => {
                let (mtime, ctime) = stored();
                mtime == time && ctime >= time
            }
        };
        if is_there {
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

    /// A time that lasts until the clock reads another.
    type Known = Times<u32, Option<u32>>;

    fn never() -> u32 {
        panic!("nobody looked")
    }

    impl Known {
        /// A write when the step of the clock is `step`.
        fn write_at(&mut self, stored: (u32, u32), step: u32, later: impl FnOnce() -> u32) -> bool {
            let later = || (later(), None);
            self.write(|| stored, |_| false, || (step, Some(step)), later)
        }
    }

    #[test]
    fn writes_in_one_step_leave_the_inode_alone() {
        let mut times = Known::of_new();
        assert!(times.write_at((10, 10), 20, never));
        assert_eq!(times.of((10, 10)), (20, 20));
        assert!(!times.write_at((10, 10), 20, never));
        times.stored(Some(20));
        assert_eq!(times.written, None);
        assert!(!times.write_at((20, 20), 20, never), "the inode has it");
        assert!(times.write_at((20, 20), 30, never));
    }

    #[test]
    fn a_step_that_lasts_answers_for_all() {
        let mut times = Known::of_new();
        times.write_at((10, 10), 20, never);
        let unread = || panic!("the clock is not asked");
        let unasked = || panic!("nor the inode");
        let lasts = |step: &Option<u32>| *step == Some(20);
        assert!(!times.write(unasked, lasts, unread, unread));
        // The step ends.
        let next = || (30, Some(30));
        assert!(times.write(unasked, |_| false, next, unread));
        assert_eq!(times.of((10, 10)), (30, 30));
        // A program looks in the step.
        times.show(30);
        let exact = || (31, Some(31));
        assert!(times.write(unasked, |_| true, unread, exact));
        assert!(!times.write(unasked, |_| true, unread, unread));
        // The inode has the time, so what it has counts.
        times.stored(Some(31));
        assert!(times.write(|| (10, 31), |_| true, || (31, None), unread));
    }

    #[test]
    fn a_write_after_a_look_shows() {
        let mut times = Known::of_new();
        times.write_at((10, 10), 20, never);
        times.show(20);
        assert!(times.write_at((10, 10), 20, || 23));
        assert_eq!(times.of((10, 10)), (23, 23));
        // The steps go on from there.
        assert!(!times.write_at((10, 10), 23, never));
        times.show(23);
        assert!(times.write_at((10, 10), 30, never), "a new step does");
    }

    #[test]
    fn a_file_read_from_the_disk_may_have_been_looked_at() {
        let mut times = Known::of_known(20);
        assert!(times.hides(20));
        assert!(!times.hides(21));
        assert!(times.write_at((20, 20), 20, || 21));
    }

    #[test]
    fn a_write_moves_a_time_that_a_program_set() {
        let mut times = Known::of_new();
        assert!(times.write_at((90, 20), 20, never), "from the future");
        assert_eq!(times.of((90, 20)), (20, 20));
        // The clock was set back since the inode changed.
        let mut times = Known::of_new();
        assert!(times.write_at((50, 50), 20, never));
        assert_eq!(times.of((50, 50)), (20, 50));
    }

    #[test]
    fn a_time_set_while_an_older_one_is_stored_stays() {
        let mut times = Known::of_new();
        times.write_at((10, 10), 20, never);
        times.write_at((10, 10), 30, never);
        times.stored(Some(20));
        assert_eq!(times.written, Some(30));
    }
}
