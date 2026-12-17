//! A page keeps visible lines at the back of a deque. Full-height scrolling
//! recycles the oldest line, leaving both history and visible text in place.

use alloc::{collections::VecDeque, vec, vec::Vec};
use core::ops::Range;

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
    // Scrolling often clears many rows with the same attributes. Keep
    // one row ready for a bulk copy into the recycled buffer.
    blank_line: Vec<Cell>,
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
        let blank_line = vec![Cell::blank(Style::default()); cols];
        Self {
            lines: (0..rows).map(|_| blank_line.clone()).collect(),
            blank_line,
            cols,
            rows,
            capacity,
            offset: 0,
            region: 0..rows,
            cursor: Cursor::default(),
            saved: Cursor::default(),
        }
    }

    pub fn history(&self) -> usize {
        self.lines.len() - self.rows
    }

    pub fn view(&self, y: usize) -> &[Cell] {
        &self.lines[self.history() - self.offset + y]
    }

    pub fn align(&mut self) {
        let cell = Cell {
            ch: 'E',
            width: 1,
            style: self.cursor.style,
        };
        for line in self.lines.iter_mut().rev().take(self.rows) {
            line.fill(cell);
        }
    }

    pub fn clear_history(&mut self) {
        self.lines.drain(..self.history());
        self.offset = 0;
    }

    pub fn resize(&mut self, cols: usize, rows: usize) {
        let blank = Cell::blank(Style::default());
        if cols != self.cols {
            self.blank_line.resize(cols, self.blank_line[0]);
            for line in &mut self.lines {
                split(line, cols, blank);
                line.resize(cols, blank);
            }
        }
        // Drop empty space below the cursor first. Lines displaced from
        // the top remain available in scrollback up to its usual limit.
        let shift = (self.cursor.y + 1).saturating_sub(rows);
        self.lines
            .resize_with(self.history() + shift + rows, || vec![blank; cols]);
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
        if self.blank_line[0] != blank {
            self.blank_line.fill(blank);
        }
        for _ in 0..count.min(end - top) {
            if !down && remember && top == 0 && end == self.rows {
                if self.offset != 0 {
                    self.offset = (self.offset + 1).min(self.capacity);
                }
                let line = if self.history() == self.capacity {
                    let mut line = self.lines.pop_front().unwrap();
                    line.copy_from_slice(&self.blank_line);
                    line
                } else {
                    self.blank_line.clone()
                };
                self.lines.push_back(line);
            } else {
                let first = self.history() + top;
                let last = self.history() + end - 1;
                let (from, to) = if down { (last, first) } else { (first, last) };
                let mut line = self.lines.remove(from).unwrap();
                line.copy_from_slice(&self.blank_line);
                self.lines.insert(to, line);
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
        let i = self.history() + y;
        let line = &mut self.lines[i];
        split(line, range.start, blank);
        split(line, range.end, blank);
        line[range].fill(blank);
        self.cursor.wrap = false;
    }

    pub fn shift(&mut self, n: usize, insert: bool) {
        let blank = Cell::blank(self.cursor.style);
        let i = self.history() + self.cursor.y;
        let line = &mut self.lines[i];
        let x = self.cursor.x;
        let n = n.min(self.cols - x);
        split(line, x, blank);
        if insert {
            split(line, self.cols - n, blank);
            line.copy_within(x..self.cols - n, x + n);
            line[x..x + n].fill(blank);
        } else {
            split(line, x + n, blank);
            line.copy_within(x + n.., x);
            line[self.cols - n..].fill(blank);
        }
        self.cursor.wrap = false;
    }

    pub fn put(&mut self, n: usize, insert: bool, wrap: bool) -> &mut [Cell] {
        if insert {
            self.shift(n, true);
        }
        let i = self.history() + self.cursor.y;
        let line = &mut self.lines[i];
        let c = &mut self.cursor;
        let x = c.x;
        let end = x + n;
        let blank = Cell::blank(c.style);
        split(line, x, blank);
        split(line, end, blank);
        c.wrap = wrap && end == self.cols;
        c.x = end.min(self.cols - 1);
        &mut line[x..end]
    }
}
