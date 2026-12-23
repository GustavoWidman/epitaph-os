use alloc::vec::Vec;

use abi::Errno;

/// The arguments of a program or its environment, as its stack has them: one
/// string after the other, each with the NUL that ends it. A program chooses
/// how many there are, so they come in pieces, and nothing else is kept for
/// each of them.
#[derive(Default)]
pub struct Strings {
    pieces: Vec<Vec<u8>>,
    count: usize,
}

impl Strings {
    /// How long a piece gets, but for one with a single longer string.
    pub const PIECE: usize = 64 << 10;

    pub fn of<'a>(strings: impl IntoIterator<Item = &'a [u8]>) -> Result<Strings, Errno> {
        let mut all = Strings::default();
        for string in strings {
            all.push(string)?;
        }
        Ok(all)
    }

    /// Whether another string, of `len` bytes, does not fit behind the last.
    pub fn is_full(&self, len: usize) -> bool {
        let last = self.pieces.last();
        last.is_some_and(|piece| piece.len() + len >= Strings::PIECE)
    }

    /// Adds `string`, as far as its first NUL if it has one.
    pub fn push(&mut self, string: &[u8]) -> Result<(), Errno> {
        if self.pieces.is_empty() || self.is_full(string.len()) {
            self.pieces.try_reserve(1).map_err(|_| Errno::ENOMEM)?;
            self.pieces.push(Vec::new());
        }
        let piece = self.pieces.last_mut().expect("there is a piece");
        append(piece, string)?;
        self.count += 1;
        Ok(())
    }

    /// Has `strings` in the place of the first.
    pub fn replace_first(&mut self, strings: &[&[u8]]) -> Result<(), Errno> {
        let mut piece = Vec::new();
        for string in strings {
            append(&mut piece, string)?;
        }
        if let Some(first) = self.pieces.first_mut() {
            let end = first.iter().position(|&byte| byte == 0);
            let others = end.map_or(&[][..], |end| &first[end + 1..]);
            piece.try_reserve(others.len()).map_err(|_| Errno::ENOMEM)?;
            piece.extend_from_slice(others);
            *first = piece;
            self.count -= 1;
        } else {
            self.pieces.push(piece);
        }
        self.count += strings.len();
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// How many bytes they have in all.
    pub fn bytes(&self) -> usize {
        self.pieces.iter().map(Vec::len).sum()
    }

    pub fn pieces(&self) -> impl DoubleEndedIterator<Item = &[u8]> {
        self.pieces.iter().map(Vec::as_slice)
    }

    /// Where each of them is if the first is at `start`.
    pub fn addresses(&self, start: u64) -> impl Iterator<Item = u64> + '_ {
        let strings = self
            .pieces()
            .flat_map(|piece| piece.split_inclusive(|&byte| byte == 0));
        strings.scan(start, |next, string| {
            let at = *next;
            *next += string.len() as u64;
            Some(at)
        })
    }
}

fn append(piece: &mut Vec<u8>, string: &[u8]) -> Result<(), Errno> {
    let string = string.split(|&byte| byte == 0).next().unwrap_or_default();
    let room = string.len() + 1;
    piece.try_reserve(room).map_err(|_| Errno::ENOMEM)?;
    piece.extend_from_slice(string);
    piece.push(0);
    Ok(())
}
