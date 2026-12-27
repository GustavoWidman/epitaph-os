use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Bytes the input queue holds at most, as `N_TTY_BUF_SIZE`.
pub(crate) const CAPACITY: usize = 4096;

/// Received input that readers have not taken yet. The variant follows `ICANON`.
#[derive(Debug)]
pub(crate) enum Input {
    Canonical {
        lines: Lines,
        /// The line the user is editing.
        editing: Vec<u8>,
        /// The cursor column where the echo of `editing` starts.
        start_column: usize,
        /// The previous byte was `VLNEXT`, so the next one is taken literally.
        literal_next: bool,
    },
    Raw(VecDeque<u8>),
}

/// Released lines, each with its terminator. An empty line is an end of file.
#[derive(Debug, Default)]
pub(crate) struct Lines {
    lines: VecDeque<Vec<u8>>,
    /// The sum of their [`Lines::cost`].
    cost: usize,
}

impl Lines {
    /// What a line takes of the queue's room, which an end of file does too.
    fn cost(line: &[u8]) -> usize {
        line.len().max(1)
    }

    pub(crate) fn push(&mut self, line: Vec<u8>) {
        self.cost += Lines::cost(&line);
        self.lines.push_back(line);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    pub(crate) fn all(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.lines.iter().map(Vec::as_slice)
    }

    /// Takes what fits in `buf` of the first line, if there is one.
    pub(crate) fn read(&mut self, buf: &mut [u8]) -> Option<usize> {
        let line = self.lines.front_mut()?;
        let n = buf.len().min(line.len());
        buf[..n].copy_from_slice(&line[..n]);
        self.cost -= Lines::cost(line);
        line.drain(..n);
        if line.is_empty() {
            self.lines.pop_front();
        } else {
            self.cost += Lines::cost(line);
        }
        Some(n)
    }

    pub(crate) fn bytes(&self) -> usize {
        self.lines.iter().map(Vec::len).sum()
    }
}

impl Input {
    pub(crate) fn new(canonical: bool) -> Input {
        if canonical {
            Input::Canonical {
                lines: Lines::default(),
                editing: Vec::new(),
                start_column: 0,
                literal_next: false,
            }
        } else {
            Input::Raw(VecDeque::new())
        }
    }

    /// How much of the queue's room is taken.
    pub(crate) fn len(&self) -> usize {
        match self {
            Input::Canonical { lines, editing, .. } => lines.cost + editing.len(),
            Input::Raw(bytes) => bytes.len(),
        }
    }

    /// Bytes a reader can take now: released lines, or every raw byte.
    pub(crate) fn available(&self) -> usize {
        match self {
            Input::Canonical { lines, .. } => lines.bytes(),
            Input::Raw(bytes) => bytes.len(),
        }
    }

    /// Converts the queue for a change of `ICANON`, keeping unread bytes.
    /// Leaving canonical mode releases the line being edited; entering it makes
    /// the raw bytes the start of a new line.
    pub(crate) fn set_canonical(&mut self, canonical: bool, column: usize) {
        match (canonical, &mut *self) {
            (false, Input::Canonical { lines, editing, .. }) => {
                let mut bytes: VecDeque<u8> = lines.lines.drain(..).flatten().collect();
                bytes.extend(editing.drain(..));
                *self = Input::Raw(bytes);
            }
            (true, Input::Raw(bytes)) => {
                *self = Input::Canonical {
                    lines: Lines::default(),
                    editing: bytes.drain(..).collect(),
                    start_column: column,
                    literal_next: false,
                };
            }
            _ => {}
        }
    }

    pub(crate) fn clear(&mut self) {
        *self = Input::new(matches!(self, Input::Canonical { .. }));
    }
}
