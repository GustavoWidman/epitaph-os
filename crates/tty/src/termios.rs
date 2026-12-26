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

/// No lock on any setting.
pub(crate) const NO_LOCKS: Termios = Termios {
    c_iflag: 0,
    c_oflag: 0,
    c_cflag: 0,
    c_lflag: 0,
    c_line: 0,
    c_cc: [0; ControlChar::NCCS.0],
};

/// `new` with what `locks` has set as it is in `old`: single flags, and whole
/// control characters.
pub(crate) fn locked(locks: &Termios, old: &Termios, new: Termios) -> Termios {
    let flags = |locks: u32, old: u32, new: u32| new & !locks | old & locks;
    let byte = |lock: u8, old: u8, new: u8| if lock == 0 { new } else { old };
    Termios {
        c_iflag: flags(locks.c_iflag, old.c_iflag, new.c_iflag),
        c_oflag: flags(locks.c_oflag, old.c_oflag, new.c_oflag),
        c_cflag: flags(locks.c_cflag, old.c_cflag, new.c_cflag),
        c_lflag: flags(locks.c_lflag, old.c_lflag, new.c_lflag),
        c_line: byte(locks.c_line, old.c_line, new.c_line),
        c_cc: core::array::from_fn(|at| byte(locks.c_cc[at], old.c_cc[at], new.c_cc[at])),
    }
}

/// The speeds the codes `B0` to `B38400` and, past [`ControlFlags::BOTHER`],
/// `B57600` to `B4000000` stand for.
const SPEEDS: [u32; 16] = [
    0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400,
];
const HIGH_SPEEDS: [u32; 15] = [
    57_600, 115_200, 230_400, 460_800, 500_000, 576_000, 921_600, 1_000_000, 1_152_000, 1_500_000,
    2_000_000, 2_500_000, 3_000_000, 3_500_000, 4_000_000,
];

/// The speed `code`, a `CBAUD` value, stands for; `None` for `BOTHER`,
/// which says the speed is elsewhere.
fn speed(code: u32) -> Option<u32> {
    let index = (code & 0xf) as usize;
    match code & ControlFlags::BOTHER.0 {
        0 => Some(SPEEDS[index]),
        _ => Some(HIGH_SPEEDS[index.checked_sub(1)?]),
    }
}

/// The input and output speeds `termios` sets, `given` where it says they
/// are numbers of their own. No input speed means that of the output.
pub(crate) fn speeds(termios: &Termios, given: [u32; 2]) -> [u32; 2] {
    let output = speed(termios.c_cflag & ControlFlags::CBAUD.0).unwrap_or(given[1]);
    let input = match (termios.c_cflag >> INPUT_SPEED_SHIFT) & ControlFlags::CBAUD.0 {
        0 => output,
        code => speed(code).unwrap_or(given[0]),
    };
    [input, output]
}

/// Where `c_cflag` keeps the code of the input speed, `IBSHIFT`.
const INPUT_SPEED_SHIFT: u32 = 16;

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
