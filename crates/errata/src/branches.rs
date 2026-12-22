//! When a CPU has to forget what it has learned from the branches of one
//! program before it runs another, for programs that ask to be guarded.

/// Whose branches a CPU guesses: the number of an address space, which no
/// other ever has, and whether the thread in it asked to be guarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner(u64);

/// What a CPU does before it runs another thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// Forget everything about the targets of branches.
    pub forgets: bool,
    /// Begin or stop to keep the other threads of the core out of its guesses.
    pub turns: bool,
}

impl Owner {
    pub const fn new(space: u64, is_guarded: bool) -> Self {
        Self(space << 1 | is_guarded as u64)
    }

    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn is_guarded(self) -> bool {
        self.0 & 1 != 0
    }

    /// What the CPU does between the last instruction of `self` in user mode
    /// and the first of `next`. A guarded thread neither learns from others nor
    /// teaches them, even those of its own process that did not ask.
    pub const fn then(self, next: Self) -> Step {
        let one_is = (self.0 | next.0) & 1 != 0;
        Step {
            forgets: self.0 != next.0 && one_is,
            turns: self.is_guarded() != next.is_guarded(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOTHING: Step = Step {
        forgets: false,
        turns: false,
    };

    #[test]
    fn nobody_asked() {
        let (one, other) = (Owner::new(1, false), Owner::new(2, false));
        assert_eq!(one.then(other), NOTHING);
        assert_eq!(one.then(one), NOTHING);
    }

    #[test]
    fn one_of_them_asked() {
        let (plain, guarded) = (Owner::new(1, false), Owner::new(2, true));
        let both = Step {
            forgets: true,
            turns: true,
        };
        assert_eq!(plain.then(guarded), both);
        assert_eq!(guarded.then(plain), both);
        // Threads of one process, too.
        assert_eq!(guarded.then(Owner::new(2, false)), both);
    }

    #[test]
    fn both_asked() {
        let (one, other) = (Owner::new(1, true), Owner::new(2, true));
        let step = one.then(other);
        assert!(step.forgets && !step.turns);
        assert_eq!(one.then(one), NOTHING);
    }

    #[test]
    fn bits_come_back() {
        let owner = Owner::new(7, true);
        assert_eq!(Owner::from_bits(owner.bits()), owner);
        assert!(owner.is_guarded());
    }
}
