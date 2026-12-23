//! A terminal in the form that the next kernel reads.

use alloc::vec::Vec;

use abi::{Errno, Pod, Termios, Termios2, Winsize};
use handover::{
    parts::{Lines, Terminal, Typed},
    Bytes,
};

use crate::{input::Input, termios::speeds, Tty};

impl Tty {
    /// All but what the terminal is and whose session it controls, which is 0
    /// here. `ENOMEM` without memory for it.
    pub fn recorded(&self) -> Result<Terminal, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Tty {
            initial,
            termios,
            window,
            foreground,
            input,
            speeds: [c_ispeed, c_ospeed],
            stopped,
            stopped_by_call,
            // What the line has not sent when this kernel stops is lost.
            output: _,
            line: _,
            // Only a pseudo-terminal has it.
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
            window: [ws_row, ws_col, ws_xpixel, ws_ypixel],
            session: 0,
            foreground: foreground.unwrap_or(0),
            is_stopped: *stopped,
            is_stopped_by_call: *stopped_by_call,
            is_exclusive: false,
            input: typed(input)?,
        })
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
