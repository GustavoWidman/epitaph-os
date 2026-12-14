use abi::{ControlChar, ControlFlags, InputFlags, LocalFlags, OutputFlags, Termios};

/// The termios of a new Linux tty: `tty_std_termios` with `INIT_C_CC`.
pub fn default_termios() -> Termios {
    let mut c_cc = [0; ControlChar::NCCS.0];
    for (index, byte) in [
        (ControlChar::VINTR, ctrl(b'C')),
        (ControlChar::VQUIT, ctrl(b'\\')),
        (ControlChar::VERASE, 0x7f),
        (ControlChar::VKILL, ctrl(b'U')),
        (ControlChar::VEOF, ctrl(b'D')),
        (ControlChar::VTIME, 0),
        (ControlChar::VMIN, 1),
        (ControlChar::VSTART, ctrl(b'Q')),
        (ControlChar::VSTOP, ctrl(b'S')),
        (ControlChar::VSUSP, ctrl(b'Z')),
        (ControlChar::VREPRINT, ctrl(b'R')),
        (ControlChar::VDISCARD, ctrl(b'O')),
        (ControlChar::VWERASE, ctrl(b'W')),
        (ControlChar::VLNEXT, ctrl(b'V')),
    ] {
        c_cc[index.0] = byte;
    }
    Termios {
        c_iflag: (InputFlags::ICRNL | InputFlags::IXON).0,
        c_oflag: (OutputFlags::OPOST | OutputFlags::ONLCR).0,
        c_cflag: (ControlFlags::B38400
            | ControlFlags::CS8
            | ControlFlags::CREAD
            | ControlFlags::HUPCL)
            .0,
        c_lflag: (LocalFlags::ISIG
            | LocalFlags::ICANON
            | LocalFlags::ECHO
            | LocalFlags::ECHOE
            | LocalFlags::ECHOK
            | LocalFlags::ECHOCTL
            | LocalFlags::ECHOKE
            | LocalFlags::IEXTEN)
            .0,
        c_line: 0,
        c_cc,
    }
}

const fn ctrl(letter: u8) -> u8 {
    letter & 0x1f
}

/// Typed views of the termios fields.
pub(crate) trait Modes {
    fn iflag(&self, flag: InputFlags) -> bool;
    fn oflag(&self, flag: OutputFlags) -> bool;
    fn lflag(&self, flag: LocalFlags) -> bool;
    /// The control character at `index`, or `None` when it is disabled (`_POSIX_VDISABLE`).
    fn cc(&self, index: ControlChar) -> Option<u8>;
    fn is(&self, index: ControlChar, byte: u8) -> bool {
        self.cc(index) == Some(byte)
    }
}

impl Modes for Termios {
    fn iflag(&self, flag: InputFlags) -> bool {
        InputFlags(self.c_iflag).contains(flag)
    }

    fn oflag(&self, flag: OutputFlags) -> bool {
        OutputFlags(self.c_oflag).contains(flag)
    }

    fn lflag(&self, flag: LocalFlags) -> bool {
        LocalFlags(self.c_lflag).contains(flag)
    }

    fn cc(&self, index: ControlChar) -> Option<u8> {
        match self.c_cc[index.0] {
            0 => None,
            byte => Some(byte),
        }
    }
}

/// A byte echoed as `^X` under `ECHOCTL`.
pub(crate) fn is_control(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f
}

/// A byte that continues a UTF-8 sequence and so takes no column of its own.
pub(crate) fn is_continuation(termios: &Termios, byte: u8) -> bool {
    termios.iflag(InputFlags::IUTF8) && byte & 0xc0 == 0x80
}
