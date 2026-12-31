//! Runs of datagrams: some that follow each other and are of one length, but for
//! the last, which may be shorter. A packet that is cut as late as it can be
//! carries one, and so may what a receiver reads.

/// How many datagrams there are, and how long they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    /// How long each is, but for the last.
    pub each: usize,
    /// How long all are together.
    pub len: usize,
    pub count: usize,
}

impl Run {
    /// Those in `len` bytes, which are one datagram unless they are more than a
    /// `segment`.
    #[inline]
    pub fn of(len: usize, segment: Option<usize>) -> Run {
        match segment {
            Some(each) if each != 0 && each < len => Run {
                each,
                len,
                count: len.div_ceil(each),
            },
            _ => Run {
                each: len,
                len,
                count: 1,
            },
        }
    }

    /// Adds `next` at the end if both are one run then, of at most `bytes` and
    /// `count` datagrams. An empty datagram is alone.
    #[inline]
    pub fn join(&mut self, next: Run, bytes: usize, count: usize) -> bool {
        let is_whole = self.each != 0 && self.len == self.each * self.count;
        let is_alike = match next.count {
            1 => next.len != 0 && next.len <= self.each,
            _ => next.each == self.each,
        };
        let fits = self.len + next.len <= bytes && self.count + next.count <= count;
        let joins = is_whole && is_alike && fits;
        if joins {
            self.len += next.len;
            self.count += next.count;
        }
        joins
    }

    /// How many bytes the most of its datagrams have that take up to `bytes` and
    /// are up to `count`. None if already the first is longer.
    #[inline]
    pub fn start(&self, bytes: usize, count: usize) -> Option<usize> {
        if self.len <= bytes && self.count <= count {
            return Some(self.len);
        }
        let count = bytes.checked_div(self.each)?.min(count);
        (count != 0).then_some(self.each * count)
    }
}

#[cfg(test)]
mod tests {
    use super::Run;

    const BYTES: usize = 1000;
    const COUNT: usize = 8;

    /// The run that datagrams of these lengths, or several of one, start with.
    fn joined(parts: &[(usize, Option<usize>)]) -> (Run, usize) {
        let mut parts = parts.iter().map(|&(len, segment)| Run::of(len, segment));
        let mut run = parts.next().unwrap();
        let more = parts.take_while(|&next| run.join(next, BYTES, COUNT));
        let more = more.count();
        (run, more + 1)
    }

    fn run(each: usize, len: usize, count: usize) -> Run {
        Run { each, len, count }
    }

    #[test]
    fn what_came_as_one_has_its_datagrams() {
        assert_eq!(Run::of(100, None), run(100, 100, 1));
        assert_eq!(Run::of(100, Some(100)), run(100, 100, 1));
        assert_eq!(Run::of(100, Some(0)), run(100, 100, 1));
        assert_eq!(Run::of(100, Some(30)), run(30, 100, 4));
        assert_eq!(Run::of(90, Some(30)), run(30, 90, 3));
        assert_eq!(Run::of(0, Some(30)), run(0, 0, 1));
    }

    #[test]
    fn a_shorter_datagram_is_the_last() {
        let one = |len| (len, None);
        assert_eq!(
            joined(&[one(50), one(50), one(20), one(20)]),
            (run(50, 120, 3), 3)
        );
        assert_eq!(joined(&[one(50), one(51)]), (run(50, 50, 1), 1));
    }

    #[test]
    fn several_that_came_as_one_go_with_others_of_their_length() {
        assert_eq!(
            joined(&[(50, None), (150, Some(50)), (120, Some(50)), (50, None)]),
            (run(50, 320, 7), 3)
        );
        assert_eq!(joined(&[(50, None), (90, Some(45))]), (run(50, 50, 1), 1));
    }

    #[test]
    fn an_empty_datagram_is_alone() {
        assert_eq!(joined(&[(0, None), (0, None)]), (run(0, 0, 1), 1));
        assert_eq!(joined(&[(50, None), (0, None)]), (run(50, 50, 1), 1));
    }

    #[test]
    fn a_run_ends_at_its_limits() {
        assert_eq!(joined(&[(10, None); 20]), (run(10, 80, 8), 8));
        assert_eq!(joined(&[(300, None); 20]), (run(300, 900, 3), 3));
    }

    #[test]
    fn a_run_starts_with_whole_datagrams() {
        let whole = run(300, 1000, 4);
        assert_eq!(whole.start(1000, 4), Some(1000));
        assert_eq!(whole.start(999, 4), Some(900));
        assert_eq!(whole.start(1000, 3), Some(900));
        assert_eq!(whole.start(299, 4), None);
        assert_eq!(run(0, 0, 1).start(10, 1), Some(0));
        assert_eq!(run(11, 11, 1).start(10, 1), None);
    }
}
