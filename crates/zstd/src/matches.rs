//! What a page has that it had before.

/// The offsets of the last matches, which have a short name.
#[derive(Clone, Copy)]
pub struct Last([usize; 3]);

impl Last {
    pub const NEW: Self = Self([1, 4, 8]);

    /// The offset that `value` stands for. `follows` says that no literal is
    /// between this match and the last one. 0 is for none.
    #[inline(always)]
    pub fn find(&mut self, value: usize, follows: bool) -> usize {
        let [first, second, third] = self.0;
        let offset = match value + usize::from(follows && value <= 3) {
            1 => return first,
            2 => {
                self.0 = [second, first, third];
                return second;
            }
            3 => third,
            4 if follows && value == 3 => first - 1,
            _ => value.wrapping_sub(3),
        };
        self.0 = [offset, first, second];
        offset
    }
}
