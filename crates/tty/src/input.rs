use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// Bytes the input queue holds at most, as `N_TTY_BUF_SIZE`.
pub(crate) const CAPACITY: usize = 4096;

/// Received input that readers have not taken yet. The variant follows `ICANON`.
#[derive(Debug)]
pub(crate) enum Input {
    Canonical {
        /// Released lines, each with its terminator. An empty line is an end of file.
        lines: VecDeque<Vec<u8>>,
        /// The line the user is editing.
        editing: Vec<u8>,
        /// The cursor column where the echo of `editing` starts.
        start_column: usize,
        /// The previous byte was `VLNEXT`, so the next one is taken literally.
        literal_next: bool,
    },
    Raw(VecDeque<u8>),
}

impl Input {
    pub(crate) fn new(canonical: bool) -> Input {
        if canonical {
            Input::Canonical {
                lines: VecDeque::new(),
                editing: Vec::new(),
                start_column: 0,
                literal_next: false,
            }
        } else {
            Input::Raw(VecDeque::new())
        }
    }

    pub(crate) fn len(&self) -> usize {
        match self {
            Input::Canonical { lines, editing, .. } => {
                lines.iter().map(Vec::len).sum::<usize>() + editing.len()
            }
            Input::Raw(bytes) => bytes.len(),
        }
    }

    /// Bytes a reader can take now: released lines, or every raw byte.
    pub(crate) fn available(&self) -> usize {
        match self {
            Input::Canonical { lines, .. } => lines.iter().map(Vec::len).sum(),
            Input::Raw(bytes) => bytes.len(),
        }
    }

    /// Converts the queue for a change of `ICANON`, keeping unread bytes.
    /// Leaving canonical mode releases the line being edited; entering it makes
    /// the raw bytes the start of a new line.
    pub(crate) fn set_canonical(&mut self, canonical: bool, column: usize) {
        match (canonical, &mut *self) {
            (false, Input::Canonical { lines, editing, .. }) => {
                let mut bytes: VecDeque<u8> = lines.drain(..).flatten().collect();
                bytes.extend(editing.drain(..));
                *self = Input::Raw(bytes);
            }
            (true, Input::Raw(bytes)) => {
                *self = Input::Canonical {
                    lines: VecDeque::new(),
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
