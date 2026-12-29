//! Incremental decoder. Controls interrupt a CSI without losing its parameters.
//! Printable text in the ordinary character set takes a separate path that
//! fills a row slice at a time, including across delayed right-margin wraps.

mod csi;
#[cfg(feature = "record")]
mod record;

#[cfg(feature = "record")]
pub use record::Copy;

use crate::{
    grid::{Charset, Page},
    Cell, Style,
};
use alloc::{boxed::Box, vec::Vec};
use unicode_width::UnicodeWidthChar;

const COLORS: [u32; 16] = [
    0x000000, 0xaa0000, 0x00aa00, 0xaa5500, 0x0000aa, 0xaa00aa, 0x00aaaa, 0xaaaaaa, 0x555555,
    0xff5555, 0x55ff55, 0xffff55, 0x5555ff, 0xff55ff, 0x55ffff, 0xffffff,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorShape {
    Hidden,
    Underline,
    LowerThird,
    LowerHalf,
    TwoThirds,
    Block,
    Bar,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Text,
    Escape,
    Designate(u8),
    Csi,
    FunctionKey,
    Osc,
    Palette,
    String,
}

/// A Linux console. Feed arbitrary fragments with [Self::write]. Read [Self::row]
/// for a snapshot and drain [Self::take_replies] into the tty input path.
pub struct Terminal {
    page: Page,
    main: Option<Box<Page>>,
    state: State,
    params: [u16; 16],
    param: usize,
    prefix: u8,
    palette_digits: u32,
    utf8: bool,
    pending: [u8; 4],
    len: usize,
    mapping: u16,
    display_controls: bool,
    insert: bool,
    newline: bool,
    wrap: bool,
    origin: bool,
    visible: bool,
    /// Application mode for the numeric keypad.
    pub keypad: bool,
    /// Application mode for the arrow keys.
    pub application_cursor: bool,
    /// DEC mouse reporting requested by the application.
    pub mouse: bool,
    /// Bracketed paste requested by the application.
    pub bracketed: bool,
    shape: CursorShape,
    tabs: Vec<bool>,
    replies: Vec<u8>,
    default: Style,
    pub(crate) reverse: bool,
    pub(crate) colors: [u32; 16],
    pub(crate) underline: Option<u8>,
    pub(crate) dim: u8,
}

impl Terminal {
    /// Dimensions are in cells. Zero dimensions are rounded up to one.
    pub fn new(cols: usize, rows: usize, history: usize) -> Self {
        let (cols, rows) = (cols.max(1), rows.max(1));
        Self {
            page: Page::new(cols, rows, history),
            main: None,
            state: State::Text,
            params: [0; 16],
            param: 0,
            prefix: 0,
            palette_digits: 0,
            utf8: true,
            pending: [0; 4],
            len: 0,
            mapping: 10,
            display_controls: false,
            insert: false,
            newline: false,
            wrap: true,
            origin: false,
            visible: true,
            keypad: false,
            application_cursor: false,
            mouse: false,
            bracketed: false,
            shape: CursorShape::Underline,
            tabs: (0..cols).map(|i| i % 8 == 0).collect(),
            replies: Vec::new(),
            default: Style::default(),
            reverse: false,
            colors: COLORS,
            underline: None,
            dim: 8,
        }
    }

    /// Linux palette, in red, green, blue order.
    pub fn palette(&self) -> [u8; 48] {
        let mut bytes = [0; 48];
        for (rgb, color) in bytes.as_chunks_mut::<3>().0.iter_mut().zip(self.colors) {
            rgb.copy_from_slice(&color.to_be_bytes()[1..]);
        }
        bytes
    }

    /// Replace all sixteen indexed colors.
    pub fn set_palette(&mut self, bytes: [u8; 48]) {
        for (color, rgb) in self.colors.iter_mut().zip(bytes.as_chunks::<3>().0) {
            *color = u32::from_be_bytes([0, rgb[0], rgb[1], rgb[2]]);
        }
    }

    /// Scroll the viewport by a signed number of rows towards live output.
    pub fn scroll(&mut self, rows: i32) {
        self.scrollback(self.page.offset.saturating_add_signed(-(rows as isize)));
    }

    pub fn cols(&self) -> usize {
        self.page.cols
    }
    pub fn rows(&self) -> usize {
        self.page.rows
    }
    /// Visible row, including any scrollback offset. The index starts at zero.
    pub fn row(&self, y: usize) -> &[Cell] {
        self.page.view(y)
    }
    pub fn history_len(&self) -> usize {
        self.page.history()
    }
    /// Number of rows to look back from live output. Zero follows the cursor.
    pub fn scrollback(&mut self, rows: usize) {
        self.page.offset = rows.min(self.history_len());
    }
    /// Live column, row and the shape visible in the viewport.
    pub fn cursor(&self) -> (usize, usize, CursorShape) {
        let c = self.page.cursor;
        (
            c.x,
            c.y,
            if self.visible && self.page.offset == 0 {
                self.shape
            } else {
                CursorShape::Hidden
            },
        )
    }

    /// Copy the viewport for a renderer that runs after the writer resumes.
    /// Keep the target's allocation across frames and leave history behind.
    pub fn snapshot(&self, target: &mut Self) {
        if (self.cols(), self.rows()) != (target.cols(), target.rows()) {
            *target = Self::new(self.cols(), self.rows(), 0);
        }
        for y in 0..self.rows() {
            target.page.live(y).copy_from_slice(self.row(y));
        }
        target.page.offset = 0;
        target.page.cursor = self.page.cursor;
        target.visible = self.visible && self.page.offset == 0;
        target.shape = self.shape;
        target.colors = self.colors;
        target.dim = self.dim;
        target.underline = self.underline;
        target.reverse = self.reverse;
    }

    pub fn take_replies(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.replies)
    }

    /// Preserve complete cells without reflow, resetting the scrolling margins.
    pub fn resize(&mut self, cols: usize, rows: usize) {
        let (cols, rows) = (cols.max(1), rows.max(1));
        self.tabs.truncate(cols);
        self.tabs
            .extend((self.tabs.len()..cols).map(|i| i % 8 == 0));
        self.page.resize(cols, rows);
        if let Some(main) = &mut self.main {
            main.resize(cols, rows);
        }
    }

    pub fn write(&mut self, mut bytes: &[u8]) {
        while let Some((&b, rest)) = bytes.split_first() {
            if self.len != 0 {
                self.pending[self.len] = b;
                self.len += 1;
                match core::str::from_utf8(&self.pending[..self.len]) {
                    Ok(s) => {
                        let ch = s.chars().next().unwrap();
                        self.len = 0;
                        self.print(ch);
                    }
                    Err(e) => {
                        if e.error_len().is_some() {
                            self.len = 0;
                            self.print(char::REPLACEMENT_CHARACTER);
                            // The offending byte may itself start a scalar or escape.
                            continue;
                        }
                    }
                }
            } else if self.state == State::Text
                && (32..127).contains(&b)
                && self.mapping == 10
                && self.page.cursor.sets[self.page.cursor.active] == Charset::Latin
            {
                let n = ascii_run(bytes);
                self.ascii(&bytes[..n]);
                bytes = &bytes[n..];
                continue;
            } else {
                self.byte(b);
            }
            bytes = rest;
        }
    }

    /// Replace an incomplete UTF-8 scalar at end of stream.
    pub fn finish(&mut self) {
        if self.len != 0 {
            self.len = 0;
            self.print(char::REPLACEMENT_CHARACTER);
        }
        self.state = State::Text;
    }

    fn ascii(&mut self, mut text: &[u8]) {
        let style = self.page.cursor.style;
        while !text.is_empty() {
            if self.page.cursor.wrap {
                self.next_line();
            }
            let n = text.len().min(self.cols() - self.page.cursor.x);
            let (run, rest) = text.split_at(n);
            let cells = self.page.put(n, self.insert, self.wrap);
            for (cell, &b) in cells.iter_mut().zip(run) {
                *cell = Cell {
                    ch: b as char,
                    style,
                    width: 1,
                };
            }
            text = rest;
        }
    }

    fn next_line(&mut self) {
        self.page.cursor.x = 0;
        self.page.index(false);
    }

    fn print(&mut self, mut ch: char) {
        let mut width = ch.width().unwrap_or(1);
        if width == 0 {
            return;
        }
        if width > self.cols() || (!self.wrap && self.page.cursor.x + width > self.cols()) {
            width = 1;
            ch = char::REPLACEMENT_CHARACTER;
        }
        if self.page.cursor.wrap || self.page.cursor.x + width > self.cols() {
            self.next_line();
        }
        let style = self.page.cursor.style;
        let cells = self.page.put(width, self.insert, self.wrap);
        cells[0] = Cell {
            ch,
            style,
            width: width as u8,
        };
        if width == 2 {
            cells[1] = Cell {
                ch: ' ',
                style,
                width: 0,
            };
        }
    }

    fn byte(&mut self, b: u8) {
        if self.state == State::String && b == 7 {
            self.state = State::Text;
            return;
        }
        if self.state == State::Text
            && self.display_controls
            && matches!(b, 1..=7 | 9 | 11 | 16..=26 | 28..=31 | 127)
        {
            self.print(ibm(if self.mapping == 12 { b ^ 128 } else { b }));
            return;
        }
        match b {
            0x1b => self.state = State::Escape,
            0x18 | 0x1a => self.state = State::Text,
            0x9b if !self.utf8 && self.mapping == 10 => self.start_csi(),
            _ if self.state == State::String => (),
            8 => {
                let c = &mut self.page.cursor;
                c.x = c.x.saturating_sub(1);
                c.wrap = false;
            }
            9 => self.tab(1, false),
            10..=12 => {
                if self.newline {
                    self.next_line();
                } else {
                    self.page.index(false);
                }
            }
            13 => {
                self.page.cursor.x = 0;
                self.page.cursor.wrap = false;
            }
            14 | 15 => self.page.cursor.active = (15 - b) as usize,
            0..=31 | 127 => (),
            _ => match self.state {
                State::Text => self.character(b),
                State::Escape => self.escape(b),
                State::Designate(which) => self.designate(which, b),
                State::Csi => self.parameter(b),
                State::FunctionKey => self.state = State::Text,
                State::Osc => match b {
                    b'P' => {
                        self.state = State::Palette;
                        self.palette_digits = 0;
                        self.param = 0;
                    }
                    b'R' => {
                        self.colors = COLORS;
                        self.state = State::Text;
                    }
                    _ => self.state = State::String,
                },
                State::Palette => {
                    if let Some(d) = (b as char).to_digit(16) {
                        self.palette_digits = self.palette_digits * 16 + d;
                        self.param += 1;
                        if self.param < 7 {
                            return;
                        }
                        self.colors[(self.palette_digits >> 24) as usize] =
                            self.palette_digits & 0xffffff;
                    }
                    self.state = State::Text;
                }
                State::String => (),
            },
        }
    }

    fn character(&mut self, b: u8) {
        let c = self.page.cursor;
        let set = c.sets[c.active];
        if self.mapping != 10 || set == Charset::Ibm {
            self.print(ibm(if self.mapping == 12 { b ^ 128 } else { b }));
        } else if self.utf8 && b >= 128 {
            if (0xc2..=0xf4).contains(&b) {
                self.pending[0] = b;
                self.len = 1;
            } else {
                self.print(char::REPLACEMENT_CHARACTER);
            }
        } else if set == Charset::Graphics && (b'_'..=b'~').contains(&b) {
            self.print(
                " ◆▒␉␌␍␊°±␤␋┘┐┌└┼⎺⎻─⎼⎽├┤┴┬│≤≥π≠£·"
                    .chars()
                    .nth((b - b'_') as usize)
                    .unwrap(),
            );
        } else {
            self.print(b as char);
        }
    }

    fn escape(&mut self, b: u8) {
        self.state = State::Text;
        match b {
            b'=' => self.keypad = true,
            b'>' => self.keypad = false,
            b'[' => self.start_csi(),
            b']' => self.state = State::Osc,
            b'P' | b'_' | b'^' => self.state = State::String,
            b'(' | b')' | b'%' | b'#' => self.state = State::Designate(b),
            b'D' => self.page.index(false),
            b'E' => self.next_line(),
            b'M' => self.page.index(true),
            b'H' => self.tabs[self.page.cursor.x] = true,
            b'Z' => self.identify(),
            b'7' => self.page.saved = self.page.cursor,
            b'8' => self.restore(),
            b'c' => {
                let capacity = self.main.as_deref().unwrap_or(&self.page).capacity;
                let replies = self.take_replies();
                *self = Self::new(self.cols(), self.rows(), capacity);
                self.replies = replies;
            }
            _ => (),
        }
    }

    fn designate(&mut self, which: u8, b: u8) {
        self.state = State::Text;
        match which {
            b'#' if b == b'8' => {
                self.page.align();
            }
            b'%' => match b {
                b'@' => self.utf8 = false,
                b'G' | b'8' => self.utf8 = true,
                _ => (),
            },
            b'(' | b')' => {
                self.page.cursor.sets[(which - b'(') as usize] = match b {
                    b'0' => Charset::Graphics,
                    b'U' => Charset::Ibm,
                    b'B' | b'K' => Charset::Latin,
                    _ => return,
                }
            }
            _ => (),
        }
    }
}

// Eight unsigned bytes at once. An ASCII run has no carries across byte
// boundaries, and the first out-of-range byte sets its own high bit.
fn ascii_run(bytes: &[u8]) -> usize {
    let mut i = 0;
    for part in bytes.as_chunks::<8>().0 {
        let w = u64::from_ne_bytes(*part);
        if (w | w.wrapping_sub(0x2020202020202020) | w.wrapping_add(0x0101010101010101))
            & 0x8080808080808080
            != 0
        {
            break;
        }
        i += 8;
    }
    i + bytes[i..]
        .iter()
        .take_while(|&&b| (32..127).contains(&b))
        .count()
}

// The linux terminfo entry selects the PC character set with SGR 11.
fn ibm(b: u8) -> char {
    const LOW: &str = " ☺☻♥♦♣♠•◘○◙♂♀♪♫☼►◄↕‼¶§▬↨↑↓→←∟↔▲▼";
    const HIGH: &str = concat!(
        "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒ",
        "áíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐",
        "└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀",
        "αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■ "
    );
    match b {
        0..=31 => LOW.chars().nth(b as usize).unwrap(),
        32..=126 => b as char,
        127 => '⌂',
        _ => HIGH.chars().nth((b - 128) as usize).unwrap(),
    }
}

impl Terminal {
    /// Read a character in a screen dump, optionally including scrollback.
    pub fn dump_cell(&self, index: usize, viewport: bool) -> Cell {
        let y = index / self.cols();
        let row = if viewport {
            self.row(y)
        } else {
            self.page.current(y)
        };
        row[index % self.cols()]
    }

    /// Write one byte of a character or its VGA color attribute.
    pub fn write_cell(&mut self, index: usize, byte: u8, attribute: bool) {
        let cols = self.cols();
        let cell = &mut self.page.live(index / cols)[index % cols];
        if attribute {
            cell.set_attribute(byte)
        } else {
            cell.ch = char::from(byte);
            cell.width = 1;
        }
    }

    /// Set the absolute cursor in the live page.
    pub fn position(&mut self, x: usize, y: usize) {
        self.page.cursor.x = x.min(self.cols() - 1);
        self.page.cursor.y = y.min(self.rows() - 1);
        self.page.cursor.wrap = false;
    }
}
