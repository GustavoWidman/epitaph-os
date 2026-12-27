//! A terminal in the form that the next kernel reads, and back.

use alloc::{collections::VecDeque, vec::Vec};

use abi::{Errno, LocalFlags, Pod, Termios, Termios2, Winsize};
use handover::{
    parts::{Lines, PseudoTerminal, Terminal, Typed},
    Bytes,
};

use crate::{
    input::{self, Input, CAPACITY},
    termios::{speeds, Modes},
    Tty, OUTPUT_LIMIT,
};

/// A copy of what waits in a terminal. Others wait for the lock of that with
/// interrupts masked, so whoever holds it gets no memory for the copy, but
/// hears that there is too little.
#[derive(Default)]
pub struct Waiting {
    /// The lines one after the other, and then the one that is typed. Or the
    /// input without lines, or the output.
    bytes: Vec<u8>,
    /// Where each line ends.
    ends: Vec<u32>,
    /// How many of both the last terminal has.
    needs: [usize; 2],
}

impl Waiting {
    /// Asks for the memory that the last copy lacked.
    pub fn make_room(&mut self) -> Result<(), Errno> {
        let [bytes, ends] = self.needs;
        self.clear();
        let has_room = self
            .bytes
            .try_reserve_exact(bytes)
            .and_then(|()| self.ends.try_reserve_exact(ends));
        has_room.map_err(|_| Errno::ENOMEM)
    }

    fn clear(&mut self) {
        self.bytes.clear();
        self.ends.clear();
    }

    /// Clears it for a copy of `bytes` bytes in `ends` lines, if it has room.
    fn begin(&mut self, bytes: usize, ends: usize) -> Option<()> {
        self.needs = [bytes, ends];
        self.clear();
        (bytes <= self.bytes.capacity() && ends <= self.ends.capacity()).then_some(())
    }

    fn copy(&mut self, input: &Input) -> Option<()> {
        match input {
            Input::Canonical { lines, editing, .. } => {
                self.begin(lines.bytes() + editing.len(), lines.all().len())?;
                for line in lines.all() {
                    self.bytes.extend_from_slice(line);
                    self.ends.push(self.bytes.len() as u32);
                }
                self.bytes.extend_from_slice(editing);
            }
            Input::Raw(bytes) => self.copy_queue(bytes)?,
        }
        Some(())
    }

    fn copy_queue(&mut self, queue: &VecDeque<u8>) -> Option<()> {
        self.begin(queue.len(), 0)?;
        let (front, back) = queue.as_slices();
        self.bytes.extend_from_slice(front);
        self.bytes.extend_from_slice(back);
        Some(())
    }

    /// Puts the copy of [`Tty::recorded`] into what that gave.
    pub fn put_into(self, terminal: &mut Terminal) -> Result<(), Errno> {
        let lines = match &mut terminal.input {
            Typed::Raw(bytes) => {
                *bytes = Bytes(self.bytes);
                return Ok(());
            }
            Typed::Lines(lines) => lines,
        };
        let whole = lines.lines.try_reserve_exact(self.ends.len());
        whole.map_err(|_| Errno::ENOMEM)?;
        let mut from = 0;
        for end in self.ends {
            let end = end as usize;
            lines.lines.push(copy_of(&self.bytes[from..end])?);
            from = end;
        }
        lines.editing = copy_of(&self.bytes[from..])?;
        Ok(())
    }

    /// The output that [`Tty::recorded_for_master`] copied.
    pub fn into_output(self) -> Bytes {
        Bytes(self.bytes)
    }
}

impl Tty {
    /// All but what the terminal is and whose session it controls, which is 0
    /// here, and its input, which goes to `waiting`. `None` without room there.
    pub fn recorded(&self, waiting: &mut Waiting) -> Option<Terminal> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Tty {
            initial,
            termios,
            locks,
            window,
            foreground,
            input,
            speeds: [c_ispeed, c_ospeed],
            stopped,
            stopped_by_call,
            // What the line has not sent when this kernel stops is lost, and
            // `recorded_for_master` has what a master is yet to read.
            output: _,
            line: _,
            packet: _,
        } = self;
        let Winsize {
            ws_row,
            ws_col,
            ws_xpixel,
            ws_ypixel,
        } = *window;
        waiting.copy(input)?;
        Some(Terminal {
            number: 0,
            device: 0,
            settings: bytes_of(*termios, [*c_ispeed, *c_ospeed]),
            initial: bytes_of(*initial, speeds(initial, [0; 2])),
            locks: locks.as_bytes().try_into().expect("the size of termios"),
            window: [ws_row, ws_col, ws_xpixel, ws_ypixel],
            session: 0,
            foreground: foreground.unwrap_or(0),
            is_stopped: *stopped,
            is_stopped_by_call: *stopped_by_call,
            is_exclusive: false,
            input: kind_of(input),
        })
    }

    /// Goes on as the terminal that the last kernel recorded as `left`. What
    /// is to go out stays. Says what is wrong with one that no kernel records,
    /// and changes nothing then.
    pub fn go_on_as(&mut self, left: &Terminal) -> Result<(), &'static str> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Terminal {
            settings,
            initial,
            locks,
            window: [ws_row, ws_col, ws_xpixel, ws_ypixel],
            foreground,
            is_stopped,
            is_stopped_by_call,
            input,
            // The kernel has them.
            number: _,
            device: _,
            session: _,
            is_exclusive: _,
        } = left;
        let settings = Termios2::read_from(settings).expect("the size of termios2");
        let initial = Termios2::read_from(initial).expect("the size of termios2");
        self.input = untyped(input, settings.termios.lflag(LocalFlags::ICANON))?;
        self.termios = settings.termios;
        self.speeds = [settings.c_ispeed, settings.c_ospeed];
        self.initial = initial.termios;
        self.locks = Termios::read_from(locks).expect("the size of termios");
        self.window = Winsize {
            ws_row: *ws_row,
            ws_col: *ws_col,
            ws_xpixel: *ws_xpixel,
            ws_ypixel: *ws_ypixel,
        };
        self.foreground = (*foreground != 0).then_some(*foreground);
        self.stopped = *is_stopped;
        self.stopped_by_call = *is_stopped_by_call;
        Ok(())
    }

    /// What the master of a pseudo-terminal has yet to read, of which the
    /// output goes to `waiting`. `None` without room there. The rest of the
    /// record is the kernel's.
    pub fn recorded_for_master(&self, waiting: &mut Waiting) -> Option<PseudoTerminal> {
        waiting.copy_queue(&self.output.queue)?;
        Some(PseudoTerminal {
            terminal: 0,
            filesystem: 0,
            index: 0,
            node: None,
            is_locked: false,
            has_packets: false,
            news: self.packet,
            is_left: false,
            output: Bytes(Vec::new()),
            column: self.output.column as u32,
        })
    }

    /// Has the master read what is in `left`. Says what is wrong with one that
    /// no kernel records, and changes nothing then.
    pub fn go_on_for_master(&mut self, left: &PseudoTerminal) -> Result<(), &'static str> {
        if left.output.0.len() > OUTPUT_LIMIT {
            return Err("more output than there is room for");
        }
        self.packet = left.news;
        self.output.queue = left.output.0.iter().copied().collect();
        self.output.column = left.column as usize;
        Ok(())
    }
}

fn bytes_of(termios: Termios, [c_ispeed, c_ospeed]: [u32; 2]) -> [u8; 44] {
    let all = Termios2 {
        termios,
        c_ispeed,
        c_ospeed,
    };
    all.as_bytes().try_into().expect("the size of termios2")
}

/// How `input` is read, without what waits.
fn kind_of(input: &Input) -> Typed {
    match input {
        Input::Canonical {
            // `Waiting` has both.
            lines: _,
            editing: _,
            start_column,
            literal_next,
        } => Typed::Lines(Lines {
            lines: Vec::new(),
            editing: Bytes(Vec::new()),
            start_column: *start_column as u32,
            is_literal_next: *literal_next,
        }),
        Input::Raw(_) => Typed::Raw(Bytes(Vec::new())),
    }
}

/// What `typed` says, for a terminal that `has_lines` or not.
fn untyped(typed: &Typed, has_lines: bool) -> Result<Input, &'static str> {
    let input = match typed {
        Typed::Lines(left) if has_lines => {
            let mut lines = input::Lines::default();
            for line in &left.lines {
                lines.push(line.0.clone());
            }
            Input::Canonical {
                lines,
                editing: left.editing.0.clone(),
                start_column: left.start_column as usize,
                literal_next: left.is_literal_next,
            }
        }
        Typed::Raw(bytes) if !has_lines => Input::Raw(bytes.0.iter().copied().collect()),
        _ => return Err("input of the other mode"),
    };
    match input.len() <= CAPACITY {
        true => Ok(input),
        false => Err("more input than there is room for"),
    }
}

fn copy_of(bytes: &[u8]) -> Result<Bytes, Errno> {
    let mut copy = Vec::new();
    let has_room = copy.try_reserve_exact(bytes.len());
    has_room.map_err(|_| Errno::ENOMEM)?;
    copy.extend_from_slice(bytes);
    Ok(Bytes(copy))
}
