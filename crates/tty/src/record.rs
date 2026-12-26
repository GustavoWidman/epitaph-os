//! A terminal in the form that the next kernel reads, and back.

use alloc::vec::Vec;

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

impl Tty {
    /// All but what the terminal is and whose session it controls, which is 0
    /// here. `ENOMEM` without memory for it.
    pub fn recorded(&self) -> Result<Terminal, Errno> {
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
        Ok(Terminal {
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
            input: typed(input)?,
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

    /// What the master of a pseudo-terminal has yet to read. The rest of the
    /// record is the kernel's. `ENOMEM` without memory for it.
    pub fn recorded_for_master(&self) -> Result<PseudoTerminal, Errno> {
        Ok(PseudoTerminal {
            terminal: 0,
            filesystem: 0,
            index: 0,
            node: None,
            is_locked: false,
            has_packets: false,
            news: self.packet,
            is_left: false,
            output: copied(self.output.queue.as_slices().into())?,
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

fn typed(input: &Input) -> Result<Typed, Errno> {
    Ok(match input {
        Input::Canonical {
            lines,
            editing,
            start_column,
            literal_next,
        } => {
            let mut whole = Vec::new();
            whole
                .try_reserve_exact(lines.all().len())
                .map_err(|_| Errno::ENOMEM)?;
            for line in lines.all() {
                whole.push(copied([line, &[]])?);
            }
            Typed::Lines(Lines {
                lines: whole,
                editing: copied([editing, &[]])?,
                start_column: *start_column as u32,
                is_literal_next: *literal_next,
            })
        }
        Input::Raw(bytes) => Typed::Raw(copied(bytes.as_slices().into())?),
    })
}

/// The opposite of [`typed`], for a terminal that `has_lines` or not.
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

/// Both halves as one.
fn copied(halves: [&[u8]; 2]) -> Result<Bytes, Errno> {
    let mut bytes = Vec::new();
    let len = halves.iter().map(|half| half.len()).sum();
    bytes.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
    for half in halves {
        bytes.extend_from_slice(half);
    }
    Ok(Bytes(bytes))
}
