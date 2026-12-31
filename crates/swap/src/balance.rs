//! `vm.swappiness`: what goes first when memory runs short, pages of programs or
//! those of files.

/// How much rather pages of programs go to swap than pages of files, up to
/// [`Swappiness::MOST`]. A page of a file that nobody uses goes first with
/// [`Swappiness::USUAL`], then those of programs that nobody used for a while,
/// and then such pages of files that programs map. With less, a part of the
/// latter goes before the pages of programs, and with more, a part of the
/// pages of programs goes before any page of a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Swappiness(u32);

impl Swappiness {
    pub const MOST: u32 = 200;
    pub const USUAL: u32 = 60;

    /// More than the most is the most.
    pub fn new(value: u32) -> Swappiness {
        Swappiness(value.min(Swappiness::MOST))
    }

    /// Whether pages of programs stay for as long as there is a page of a file
    /// that nobody used for a while.
    pub fn spares_programs(self) -> bool {
        self.0 == 0
    }

    /// How many of `wanted` pages are to come from programs before any comes
    /// from a file.
    pub fn before_files(self, wanted: u64) -> u64 {
        let more = self.0.saturating_sub(Swappiness::USUAL);
        part(wanted, more, Swappiness::MOST - Swappiness::USUAL)
    }

    /// How many of `wanted` pages, for which no file has pages that nobody uses,
    /// are to come from files that programs map before any comes from the
    /// programs.
    pub fn from_mapped_files(self, wanted: u64) -> u64 {
        let less = Swappiness::USUAL.saturating_sub(self.0);
        part(wanted, less, Swappiness::USUAL)
    }
}

/// `some` of `all` parts of `wanted`.
fn part(wanted: u64, some: u32, all: u32) -> u64 {
    (u128::from(wanted) * u128::from(some) / u128::from(all)) as u64
}
