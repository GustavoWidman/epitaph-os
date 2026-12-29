//! A page keeps visible lines at the back of a deque. Full-height scrolling
//! recycles the oldest line, leaving both history and visible text in place.

use alloc::{collections::VecDeque, vec, vec::Vec};
use core::{cell::OnceCell, ops::Range};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Color {
    Indexed(u8),
    Rgb(u8, u8, u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Style {
    pub fg: Color,
    pub bg: Color,
    pub(crate) flags: u8,
}

impl Style {
    pub const BOLD: u8 = 1;
    pub const DIM: u8 = 2;
    pub const ITALIC: u8 = 4;
    pub const UNDERLINE: u8 = 8;
    pub const BLINK: u8 = 16;
    pub const REVERSE: u8 = 32;

    pub fn has(self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

impl Default for Style {
    fn default() -> Self {
        Self {
            fg: Color::Indexed(7),
            bg: Color::Indexed(0),
            flags: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cell {
    pub ch: char,
    pub style: Style,
    /// A wide character occupies a pair of cells with widths 2 and 0.
    pub width: u8,
}

impl Cell {
    pub(crate) fn blank(style: Style) -> Self {
        Self {
            ch: ' ',
            width: 1,
            style: Style { flags: 0, ..style },
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Charset {
    #[default]
    Latin,
    Graphics,
    Ibm,
}

#[derive(Clone, Copy)]
pub(super) struct Cursor {
    pub x: usize,
    pub y: usize,
    pub style: Style,
    pub sets: [Charset; 2],
    pub active: usize,
    pub wrap: bool,
}

impl Default for Cursor {
    fn default() -> Self {
        Self {
            x: 0,
            y: 0,
            style: Style::default(),
            sets: [Charset::Latin, Charset::Graphics],
            active: 0,
            wrap: false,
        }
    }
}

pub(super) struct Page {
    lines: VecDeque<Vec<Cell>>,
    // Empty rows share a single default line on read. A page that nobody
    // has read or written owns no cells, even with scrollback enabled.
    blank_line: OnceCell<Vec<Cell>>,
    pub cols: usize,
    pub rows: usize,
    pub capacity: usize,
    pub offset: usize,
    pub region: Range<usize>,
    pub cursor: Cursor,
    pub saved: Cursor,
}

// Sever any wide glyph across an edit boundary, before moving the cells.
fn split(line: &mut [Cell], at: usize, blank: Cell) {
    if at > 0 && at < line.len() && line[at].width == 0 {
        line[at - 1..=at].fill(blank);
    }
}

impl Page {
    pub fn new(cols: usize, rows: usize, capacity: usize) -> Self {
        Self {
            lines: VecDeque::new(),
            blank_line: OnceCell::new(),
            cols,
            rows,
            capacity,
            offset: 0,
            region: 0..rows,
            cursor: Cursor::default(),
            saved: Cursor::default(),
        }
    }

    /// One of `lines`, as [`Page::lines`] gives them, of which it keeps as many
    /// as it has room for.
    #[cfg(feature = "record")]
    pub fn with_lines(
        cols: usize,
        rows: usize,
        capacity: usize,
        lines: VecDeque<Vec<Cell>>,
    ) -> Self {
        let mut page = Self::new(cols, rows, capacity);
        page.lines = lines;
        page.lines.drain(..page.history().saturating_sub(capacity));
        page
    }

    /// Those out of sight and then those that scroll there, or none if nobody
    /// wrote on the page. A line where nobody did has no cell.
    #[cfg(feature = "record")]
    pub fn lines(&self) -> impl Iterator<Item = &[Cell]> {
        self.lines.iter().map(Vec::as_slice)
    }

    pub fn history(&self) -> usize {
        self.lines.len().saturating_sub(self.rows)
    }

    fn line(&self, index: usize) -> &[Cell] {
        match self.lines.get(index) {
            Some(line) if !line.is_empty() => line,
            _ => self
                .blank_line
                .get_or_init(|| vec![Cell::blank(Style::default()); self.cols]),
        }
    }

    pub fn current(&self, y: usize) -> &[Cell] {
        self.line(self.history() + y)
    }

    fn prepare(&mut self) {
        if self.lines.is_empty() {
            self.lines.resize_with(self.rows, Vec::new);
        }
    }

    pub fn live(&mut self, y: usize) -> &mut [Cell] {
        self.prepare();
        let index = self.history() + y;
        let line = &mut self.lines[index];
        if line.is_empty() {
            line.resize(self.cols, Cell::blank(Style::default()));
        }
        line
    }

    pub fn view(&self, y: usize) -> &[Cell] {
        self.line(self.history() - self.offset + y)
    }

    pub fn align(&mut self) {
        let cell = Cell {
            ch: 'E',
            width: 1,
            style: self.cursor.style,
        };
        for row in 0..self.rows {
            self.live(row).fill(cell);
        }
    }

    pub fn clear_history(&mut self) {
        self.lines.drain(..self.history());
        self.offset = 0;
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let blank = Cell::blank(Style::default());
        if cols != self.cols {
            self.blank_line.take();
            for line in self.lines.iter_mut().filter(|line| !line.is_empty()) {
                split(line, cols, blank);
                line.resize(cols, blank);
            }
        }
        // Drop empty space below the cursor first. Lines displaced from
        // the top remain available in scrollback up to its usual limit.
        let shift = (self.cursor.y + 1).saturating_sub(rows);
        if !self.lines.is_empty() || shift != 0 {
            self.lines
                .resize_with(self.history() + shift + rows, Vec::new);
        }
        self.rows = rows;
        self.cols = cols;
        self.lines
            .drain(..self.history().saturating_sub(self.capacity));
        self.offset = self.offset.min(self.history());
        self.region = 0..rows;
        for c in [&mut self.cursor, &mut self.saved] {
            c.x = c.x.min(cols - 1);
            c.y = c.y.saturating_sub(shift).min(rows - 1);
            c.wrap = false;
        }
    }

    pub fn scroll(&mut self, top: usize, count: usize, down: bool, remember: bool) {
        let end = self.region.end;
        let blank = Cell::blank(self.cursor.style);
        self.prepare();
        let clear = |mut line: Vec<Cell>| {
            if blank != Cell::blank(Style::default()) {
                line.resize(self.cols, blank);
                line.fill(blank);
            } else if !line.is_empty() {
                // Reuse the oldest row and clear it with a bulk copy.
                line.copy_from_slice(self.blank_line.get_or_init(|| vec![blank; self.cols]));
            }
            line
        };
        for _ in 0..count.min(end - top) {
            if !down && remember && top == 0 && end == self.rows {
                if self.offset != 0 {
                    self.offset = (self.offset + 1).min(self.capacity);
                }
                let line = if self.history() == self.capacity {
                    self.lines.pop_front().unwrap()
                } else {
                    Vec::new()
                };
                self.lines.push_back(clear(line));
            } else {
                let first = self.history() + top;
                let last = self.history() + end - 1;
                let (from, to) = if down { (last, first) } else { (first, last) };
                let line = self.lines.remove(from).unwrap();
                self.lines.insert(to, clear(line));
            }
        }
    }

    pub fn index(&mut self, reverse: bool) {
        let y = self.cursor.y;
        self.cursor.wrap = false;
        if (reverse && y == self.region.start) || (!reverse && y + 1 == self.region.end) {
            self.scroll(self.region.start, 1, reverse, true);
        } else {
            self.cursor.y = if reverse {
                y.saturating_sub(1)
            } else {
                (y + 1).min(self.rows - 1)
            };
        }
    }

    pub fn erase(&mut self, y: usize, range: Range<usize>) {
        let blank = Cell::blank(self.cursor.style);
        self.cursor.wrap = false;
        if blank == Cell::blank(Style::default()) {
            let index = self.history() + y;
            let Some(line) = self.lines.get_mut(index) else {
                return;
            };
            if line.is_empty() || range == (0..self.cols) {
                *line = Vec::new();
                return;
            }
        }
        let line = self.live(y);
        split(line, range.start, blank);
        split(line, range.end, blank);
        line[range].fill(blank);
    }

    pub fn shift(&mut self, n: usize, insert: bool) {
        let blank = Cell::blank(self.cursor.style);
        let x = self.cursor.x;
        let cols = self.cols;
        let n = n.min(cols - x);
        let line = self.live(self.cursor.y);
        split(line, x, blank);
        if insert {
            split(line, cols - n, blank);
            line.copy_within(x..cols - n, x + n);
            line[x..x + n].fill(blank);
        } else {
            split(line, x + n, blank);
            line.copy_within(x + n.., x);
            line[cols - n..].fill(blank);
        }
        self.cursor.wrap = false;
    }

    pub fn put(&mut self, n: usize, insert: bool, wrap: bool) -> &mut [Cell] {
        if insert {
            self.shift(n, true);
        }
        let x = self.cursor.x;
        let end = x + n;
        let blank = Cell::blank(self.cursor.style);
        self.cursor.wrap = wrap && end == self.cols;
        self.cursor.x = end.min(self.cols - 1);
        let line = self.live(self.cursor.y);
        split(line, x, blank);
        split(line, end, blank);
        &mut line[x..end]
    }
}

/// Translate between ANSI and VGA order by exchanging red and blue.
fn vga(n: u8) -> u8 {
    n & 10 | (n & 1) << 2 | (n & 4) >> 2
}

impl Cell {
    /// The color attribute byte used in /dev/vcsa.
    pub fn attribute(self) -> u8 {
        let index = |color, default| match color {
            Color::Indexed(n) => vga(n),
            _ => default,
        };
        let mut fg = index(self.style.fg, 7);
        let mut bg = index(self.style.bg, 0);
        if self.style.has(Style::REVERSE) {
            core::mem::swap(&mut fg, &mut bg)
        }
        if self.style.has(Style::BOLD) {
            fg |= 8
        }
        if self.style.has(Style::BLINK) {
            bg |= 8
        }
        fg | bg << 4
    }

    pub(super) fn set_attribute(&mut self, attr: u8) {
        self.style = Style {
            fg: Color::Indexed(vga(attr)),
            bg: Color::Indexed(vga(attr >> 4)),
            flags: 0,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_rows_allocate_only_on_write() {
        let mut page = Page::new(100, 37, 256);
        page.erase(0, 0..100);
        assert_eq!(page.lines.capacity(), 0);
        assert!(page.blank_line.get().is_none());
        page.live(1)[0].ch = 'A';
        assert_eq!(page.lines.iter().filter(|line| !line.is_empty()).count(), 1);
        assert_eq!(page.view(0)[0].ch, ' ');
        page.scroll(0, 2, false, true);
        assert_eq!(page.history(), 2);
        assert_eq!(page.lines.iter().filter(|line| !line.is_empty()).count(), 1);
        page.offset = 2;
        assert_eq!(page.view(1)[0].ch, 'A');
        page.resize(80, 24);
        assert_eq!(page.view(0).len(), 80);
        assert_eq!(page.view(1)[0].ch, 'A');
        page.clear_history();
        assert!(page.lines.iter().all(Vec::is_empty));
    }
}
