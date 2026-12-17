//! Control sequence introducer and Linux console private commands.
//! Parameter storage is bounded even when a sequence never terminates.

use super::{CursorShape, State, Terminal};
use crate::{grid::Page, Color, Style};
use alloc::boxed::Box;

impl Terminal {
    pub(super) fn start_csi(&mut self) {
        self.params.fill(0);
        self.param = 0;
        self.prefix = 0;
        self.state = State::Csi;
    }

    pub(super) fn parameter(&mut self, b: u8) {
        let current = &mut self.params[self.param];
        match b {
            b'0'..=b'9' => *current = current.saturating_mul(10).saturating_add((b - b'0').into()),
            b';' if self.param + 1 < self.params.len() => self.param += 1,
            b'?' | b' ' if self.prefix == 0 => self.prefix = b,
            b'[' => self.state = State::FunctionKey,
            0x40..=0x7e => {
                self.state = State::Text;
                let params = self.params;
                self.command(b, &params[..=self.param]);
            }
            _ => self.prefix = 255, // consume unsupported sequences through the final byte
        }
    }

    pub(super) fn identify(&mut self) {
        self.replies.extend_from_slice(b"\x1b[?6c");
    }

    pub(super) fn move_to(&mut self, x: usize, y: usize) {
        let p = &mut self.page;
        p.cursor.x = x.min(p.cols - 1);
        p.cursor.y = if self.origin {
            y.clamp(p.region.start, p.region.end - 1)
        } else {
            y.min(p.rows - 1)
        };
        p.cursor.wrap = false;
    }

    pub(super) fn restore(&mut self) {
        self.page.cursor = self.page.saved;
        self.move_to(self.page.cursor.x, self.page.cursor.y);
    }

    pub(super) fn tab(&mut self, n: usize, back: bool) {
        let c = &mut self.page.cursor;
        for _ in 0..n {
            if back {
                if c.x == 0 {
                    break;
                }
                c.x = self.tabs[..c.x].iter().rposition(|&t| t).unwrap_or(0);
            } else {
                if c.x + 1 == self.page.cols {
                    break;
                }
                c.x = (c.x + 1..self.page.cols)
                    .find(|&i| self.tabs[i])
                    .unwrap_or(self.page.cols - 1);
            }
        }
        c.wrap = false;
    }

    fn command(&mut self, b: u8, args: &[u16]) {
        let a = args[0];
        let n = usize::from(a.max(1));
        let second = usize::from(self.params[1]);
        let (x, y, _) = self.cursor();
        let start = if self.origin {
            self.page.region.start
        } else {
            0
        };
        match (self.prefix, b) {
            (0 | b'?', b'h' | b'l') => {
                for &mode in args {
                    self.mode(mode, b == b'h');
                }
            }
            (b'?', b'c') => {
                self.shape = match a & 15 {
                    1 if a & 16 == 0 => CursorShape::Hidden,
                    0 | 2 => CursorShape::Underline,
                    3 => CursorShape::LowerThird,
                    4 => CursorShape::LowerHalf,
                    5 => CursorShape::TwoThirds,
                    _ => CursorShape::Block,
                }
            }
            (b' ', b'q') => {
                self.shape = match a {
                    3 | 4 => CursorShape::Underline,
                    5 | 6 => CursorShape::Bar,
                    _ => CursorShape::Block,
                }
            }
            (0, b'c') if a == 0 => self.identify(),
            (0, b'n') if a == 5 => self.replies.extend_from_slice(b"\x1b[0n"),
            (0, b'n') if a == 6 => {
                use core::fmt::Write;
                let mut reply = alloc::string::String::new();
                write!(reply, "\x1b[{};{}R", y.saturating_sub(start) + 1, x + 1).unwrap();
                self.replies.extend_from_slice(reply.as_bytes());
            }
            (0, b'A') => self.move_to(x, y.saturating_sub(n)),
            (0, b'B' | b'e') => self.move_to(x, y + n),
            (0, b'C' | b'a') => self.move_to(x + n, y),
            (0, b'D') => self.move_to(x.saturating_sub(n), y),
            (0, b'E') => self.move_to(0, y + n),
            (0, b'F') => self.move_to(0, y.saturating_sub(n)),
            (0, b'G' | b'`') => self.move_to(n - 1, y),
            (0, b'H' | b'f') => self.move_to(second.saturating_sub(1), start + n - 1),
            (0, b'd') => self.move_to(x, start + n - 1),
            (0, b'I' | b'Z') => self.tab(n, b == b'Z'),
            (0, b'g') => match a {
                0 => self.tabs[x] = false,
                3 => self.tabs.fill(false),
                _ => (),
            },
            (0, b'J') => {
                let cols = self.cols();
                let rows = self.rows();
                match a {
                    0 => {
                        self.page.erase(y, x..cols);
                        for i in y + 1..rows {
                            self.page.erase(i, 0..cols);
                        }
                    }
                    1 => {
                        for i in 0..y {
                            self.page.erase(i, 0..cols);
                        }
                        self.page.erase(y, 0..x + 1);
                    }
                    2 | 3 => {
                        if a == 3 {
                            self.page.clear_history();
                        }
                        for i in 0..rows {
                            self.page.erase(i, 0..cols);
                        }
                    }
                    _ => (),
                }
            }
            (0, b'K') => match a {
                0 => self.page.erase(y, x..self.cols()),
                1 => self.page.erase(y, 0..x + 1),
                2 => self.page.erase(y, 0..self.cols()),
                _ => (),
            },
            (0, b'X') => self.page.erase(y, x..(x + n).min(self.cols())),
            (0, b'@' | b'P') => self.page.shift(n, b == b'@'),
            (0, b'L' | b'M') if self.page.region.contains(&y) => {
                self.page.scroll(y, n, b == b'L', false);
                self.page.cursor.wrap = false;
            }
            (0, b'S' | b'T') => self.page.scroll(self.page.region.start, n, b == b'T', true),
            (0, b'r') => {
                let bottom = if second == 0 { self.rows() } else { second };
                if n < bottom && bottom <= self.rows() {
                    self.page.region = n - 1..bottom;
                    self.move_to(0, 0);
                }
            }
            (0, b's') => self.page.saved = self.page.cursor,
            (0, b'u') => self.restore(),
            (0, b'm') => self.rendition(args),
            (0, b']') => match a {
                1 if second < 16 => self.underline = Some(second as u8),
                2 if second < 16 => self.dim = second as u8,
                8 => {
                    self.default = Style {
                        flags: 0,
                        ..self.page.cursor.style
                    };
                    self.page.cursor.style = self.default;
                }
                _ => (),
            },
            _ => (),
        }
    }

    fn mode(&mut self, mode: u16, on: bool) {
        match (self.prefix, mode) {
            (0, 3) => self.display_controls = on,
            (0, 4) => self.insert = on,
            (0, 20) => self.newline = on,
            (b'?', 1) => self.application_cursor = on,
            (b'?', 9 | 1000 | 1002 | 1003) => self.mouse = on,
            (b'?', 2004) => self.bracketed = on,
            (b'?', 5) => self.reverse = on,
            (b'?', 6) => {
                self.origin = on;
                self.move_to(0, 0);
            }
            (b'?', 7) => {
                self.wrap = on;
                self.page.cursor.wrap = false;
            }
            (b'?', 25) => self.visible = on,
            (b'?', 1049) if on && self.main.is_none() => {
                let page = Page::new(self.cols(), self.rows(), 0);
                self.main = Some(Box::new(core::mem::replace(&mut self.page, page)));
            }
            (b'?', 1049) if !on => {
                if let Some(main) = self.main.take() {
                    self.page = *main;
                }
            }
            // Mouse and bracketed-paste requests have no display effect.
            _ => (),
        }
    }

    fn rendition(&mut self, mut args: &[u16]) {
        let s = &mut self.page.cursor.style;
        while let Some((&a, rest)) = args.split_first() {
            args = rest;
            match a {
                0 => *s = self.default,
                1 => s.flags = (s.flags & !Style::DIM) | Style::BOLD,
                2 => s.flags = (s.flags & !Style::BOLD) | Style::DIM,
                3 => s.flags |= Style::ITALIC,
                4 | 21 => s.flags |= Style::UNDERLINE,
                5 => s.flags |= Style::BLINK,
                7 => s.flags |= Style::REVERSE,
                10..=12 => {
                    self.mapping = a;
                    self.display_controls = a != 10;
                }
                22 => s.flags &= !(Style::BOLD | Style::DIM),
                23 => s.flags &= !Style::ITALIC,
                24 => s.flags &= !Style::UNDERLINE,
                25 => s.flags &= !Style::BLINK,
                27 => s.flags &= !Style::REVERSE,
                30..=37 => s.fg = Color::Indexed(a as u8 - 30),
                40..=47 => s.bg = Color::Indexed(a as u8 - 40),
                90..=97 => s.fg = Color::Indexed(a as u8 - 90 + 8),
                100..=107 => s.bg = Color::Indexed(a as u8 - 100 + 8),
                39 => s.fg = self.default.fg,
                49 => s.bg = self.default.bg,
                38 | 48 => {
                    let color = match *args {
                        [5, index, ref rest @ ..] => {
                            args = rest;
                            Color::Indexed(index.min(255) as u8)
                        }
                        [2, r, g, b, ref rest @ ..] => {
                            args = rest;
                            Color::Rgb(r.min(255) as u8, g.min(255) as u8, b.min(255) as u8)
                        }
                        _ => break,
                    };
                    if a == 38 {
                        s.fg = color;
                    } else {
                        s.bg = color;
                    }
                }
                _ => (),
            }
        }
    }
}
