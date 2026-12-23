//! How much memory the packets of one user may take, of what those of all may.
//!
//! A user may have as much as is still free for everybody. So one alone has
//! half of it, two have a third each, and however much the others want, there
//! is always something left for who comes next.

/// Whether a user that has `own` of the `taken` bytes may have `more`, where
/// all may have `most`.
pub const fn may_have(most: usize, taken: usize, own: usize, more: usize) -> bool {
    let free = most.saturating_sub(taken);
    own.saturating_add(more) <= free.saturating_sub(more)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOST: usize = 12_000;

    /// Has each of `users` take one byte after another in turn for as long as
    /// it may.
    fn fill(users: &mut [usize]) {
        loop {
            let before: usize = users.iter().sum();
            for at in 0..users.len() {
                let taken = users.iter().sum();
                users[at] += usize::from(may_have(MOST, taken, users[at], 1));
            }
            if users.iter().sum::<usize>() == before {
                return;
            }
        }
    }

    #[test]
    fn users_have_equal_shares() {
        let mut one = [0];
        fill(&mut one);
        assert_eq!(one, [MOST / 2]);
        let mut three = [0; 3];
        fill(&mut three);
        assert!(three.iter().all(|own| own.abs_diff(MOST / 4) <= 3));
    }

    /// Whoever was first gives nothing back, and may not take more either.
    #[test]
    fn there_is_something_for_the_next() {
        let mut two = [MOST / 2, 0];
        fill(&mut two);
        assert_eq!(two, [MOST / 2, MOST / 4]);
        // As its packets leave, the first gets no more than the second has.
        two[0] = 0;
        fill(&mut two);
        assert!(two[0].abs_diff(two[1]) <= MOST / 6, "{two:?}");
    }

    #[test]
    fn nobody_has_more_than_there_is() {
        assert!(may_have(MOST, 0, 0, MOST / 2));
        assert!(!may_have(MOST, 0, 0, MOST / 2 + 1));
        assert!(!may_have(MOST, MOST + 1, 0, 1));
        assert!(!may_have(MOST, 0, 0, usize::MAX));
        assert!(may_have(MOST, MOST, 0, 0));
    }
}
