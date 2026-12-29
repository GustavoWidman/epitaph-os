//! What is on the screens of the virtual consoles that programs have as their
//! terminals, and which program has a say in what is in front.

use alloc::vec::Vec;

use super::Terminal;
use crate::{
    waiting::PART,
    wire::{bits, choices, fields, Bytes, Field},
};

fields! {
    /// The screen of a virtual console, but for the [text](ScreenText).
    pub struct Screen {
        /// The [`Terminal`] that has it.
        pub terminal: u32,
        pub columns: u32,
        pub rows: u32,
        /// They are as many as fit on the screen of the machine.
        pub is_whole: bool,
        /// The page that is there to see.
        pub page: ScreenPage,
        /// The one that comes back once a program is done with the other.
        pub hidden: Option<ScreenPage>,
        pub modes: ScreenModes,
        pub shape: CursorShape,
        /// The columns with a tab stop, in rising order.
        pub tabs: Vec<u16>,
        /// What a program gets that asks for the usual colors.
        pub usual: TextStyle,
        /// The colors of underlined and of dim text, of the palette.
        pub underline: Option<u8>,
        pub dim: u8,
        pub sequence: Sequence,
        pub typing: Typing,
    }

    pub struct ScreenPage {
        /// How many lines above its last ones the page shows.
        pub scrolled: u32,
        /// The first row of those that scroll, and the one below them.
        pub region: [u32; 2],
        pub cursor: ScreenCursor,
        /// Where a program can have it go back to.
        pub saved: ScreenCursor,
    }

    pub struct ScreenCursor {
        pub column: u32,
        pub row: u32,
        /// The next character goes to the next line.
        pub is_past_end: bool,
        pub style: TextStyle,
        pub first: Characters,
        pub second: Characters,
        /// The next character is one of `second`.
        pub is_in_second: bool,
    }

    /// Colors, each of which is one of the first 256 of the palette or [`RGB`]
    /// with its red, green and blue.
    ///
    /// [`RGB`]: TextStyle::RGB
    pub struct TextStyle {
        pub foreground: u32,
        pub background: u32,
        pub marks: TextMarks,
    }

    /// What of a control sequence has come so far.
    pub struct Sequence {
        pub within: Within,
        /// The number that is read, among those before it.
        pub place: u8,
        pub numbers: [u16; 16],
        pub prefix: u8,
        /// The digits of a color, of which `place` have come.
        pub color: u32,
        /// The first bytes of a character of UTF-8.
        pub character: Bytes,
        /// What `ESC [ 10 m` and the two after it chose.
        pub mapping: u32,
    }

    /// What keys did that show once others are pressed.
    pub struct Typing {
        /// The modifiers that hold until somebody takes them back, and those
        /// that hold for the next key.
        pub locks: u8,
        pub sticky: u8,
        /// The next character is an accent.
        pub composes: bool,
        pub accent: Option<u32>,
        /// The number of a character so far.
        pub number: Option<u32>,
    }

    /// Some lines of a page, which go on in the next one of these. The oldest
    /// that has scrolled out of sight is the first.
    pub struct ScreenText {
        pub terminal: u32,
        /// They are of [`Screen::hidden`].
        pub is_hidden: bool,
        /// How many cells of each have something, from the left.
        pub lines: Vec<u32>,
        pub runs: Vec<TextRun>,
        /// The character of each cell, in UTF-8. A wide one has a space behind
        /// it.
        pub text: Bytes,
    }

    /// Cells that look alike.
    pub struct TextRun {
        pub cells: u16,
        pub style: TextStyle,
    }

    /// Which programs have a say in what is in front, and what they have yet to
    /// hear of that.
    pub struct ConsoleControl {
        /// `TIOCL_BLANKSCREEN`.
        pub is_blank: bool,
        /// The keys that are down for a program that reads their numbers, which
        /// then hears that they are not.
        pub held: Vec<u8>,
        /// In the order of their consoles.
        pub modes: Vec<ConsoleMode>,
        /// The files, in rising order, whose `poll` tells of each switch.
        pub hearers: Vec<u32>,
    }

    /// `VT_SETMODE` on a console.
    pub struct ConsoleMode {
        pub number: u32,
        /// The `waitv`, `relsig` and `acqsig` of `struct vt_mode`.
        pub wait: u8,
        pub release: u16,
        pub acquire: u16,
        /// None with `VT_AUTO`.
        pub controller: Option<ConsoleController>,
    }

    pub struct ConsoleController {
        pub pid: i32,
        /// The console that comes to the front once it lets go.
        pub pending: Option<u32>,
    }
}

choices! {
    pub enum CursorShape {
        0 => Hidden,
        1 => Underline,
        2 => LowerThird,
        3 => LowerHalf,
        4 => TwoThirds,
        5 => Block,
        6 => Bar,
    }

    pub enum Characters {
        0 => Latin,
        1 => Graphics,
        2 => Ibm,
    }

    pub enum Within {
        0 => Text,
        1 => Escape,
        /// After `ESC` and one of `(`, `)`, `%` and `#`.
        2 => Designation(u8),
        3 => Numbers,
        4 => FunctionKey,
        5 => Command,
        6 => Color,
        7 => Ignored,
    }
}

bits! {
    pub struct ScreenModes: u32 {
        UTF8 = 1,
        SHOWS_CONTROLS = 2,
        INSERTS = 4,
        /// A new line begins in the first column.
        RETURNS = 8,
        WRAPS = 0x10,
        /// Rows count from the first that scrolls.
        IS_RELATIVE = 0x20,
        HAS_CURSOR = 0x40,
        KEYPAD = 0x80,
        CURSOR_KEYS = 0x100,
        MOUSE = 0x200,
        PASTE = 0x400,
        REVERSE = 0x800,
    }

    pub struct TextMarks: u8 {
        BOLD = 1,
        DIM = 2,
        ITALIC = 4,
        UNDERLINE = 8,
        BLINK = 0x10,
        REVERSE = 0x20,
    }
}

impl Screen {
    /// The most lines that a console keeps of those that are out of sight.
    pub const HISTORY: usize = 256;
    /// The most columns or rows, and the most cells that are in sight.
    pub const SIDE: u32 = u16::MAX as u32;
    pub const CELLS: u64 = 1 << 20;
}

impl TextStyle {
    pub const RGB: u32 = 1 << 24;
    pub const USUAL: Self = Self {
        foreground: 7,
        background: 0,
        marks: TextMarks(0),
    };
}

impl TextRun {
    /// How long one is in a section.
    pub const BYTES: usize = <Self as Field>::LEAST;
}

impl ScreenText {
    /// The next line goes to another one once there are so many bytes.
    pub const MOST: usize = PART;
}

impl Sequence {
    /// The digits of a color.
    pub const DIGITS: u8 = 7;
}

/// The major number of the virtual consoles, of which the second half of the
/// minor ones are serial ports.
const MAJOR: u64 = 4;
const CONSOLES: u64 = 64;

impl Terminal {
    /// Which virtual console it is, if it is one.
    pub fn console(&self) -> Option<u32> {
        let number = self.device.checked_sub(MAJOR << 8)?;
        (1..CONSOLES).contains(&number).then_some(number as u32)
    }

    /// The device number of virtual console `number`.
    pub fn of_console(number: u32) -> u64 {
        MAJOR << 8 | u64::from(number)
    }
}
