//! Convert cells to scanline runs in ordinary memory. The surface may be
//! write-combining or uncached. It never supplies pixels to the renderer.

use crate::{Cell, Color, CursorShape, Font, Style, Terminal, SMALL};
use alloc::vec::Vec;

/// A write-only rectangle. The caller supplies at least the terminal's columns
/// times the font width by its rows times the font height. Coordinates and
/// lengths are in pixels. A driver handles pitch and device stores here.
pub trait Surface {
    fn row(&mut self, y: usize, x: usize, pixels: &[u32]);
}

/// GOP byte order in memory on little-endian machines, or explicit channel masks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Rgbx,
    Bgrx,
    Masks { red: u32, green: u32, blue: u32 },
}

impl PixelFormat {
    /// Pack 0xRRGGBB, leaving reserved bits zero.
    pub fn pack(self, rgb: u32) -> u32 {
        let [b, g, r, _] = rgb.to_le_bytes();
        match self {
            Self::Rgbx => u32::from_le_bytes([r, g, b, 0]),
            Self::Bgrx => rgb & 0xffffff,
            Self::Masks { red, green, blue } => {
                channel(r, red) | channel(g, green) | channel(b, blue)
            }
        }
    }
}

// Scale to the available bits, including non-contiguous masks.
fn channel(value: u8, mut mask: u32) -> u32 {
    let max = (1u64 << mask.count_ones()) - 1;
    let mut scaled = (u64::from(value) * max + 127) / 255;
    let mut pixel = 0;
    while mask != 0 {
        pixel |= ((scaled & 1) as u32) << mask.trailing_zeros();
        mask &= mask - 1;
        scaled >>= 1;
    }
    pixel
}

fn rgb(color: Color, term: &Terminal, bright: bool) -> u32 {
    let rgb = match color {
        Color::Indexed(i @ 0..=15) => {
            return term.colors[usize::from(if bright { i | 8 } else { i })]
        }
        Color::Indexed(i @ 16..=231) => {
            let levels = [0, 95, 135, 175, 215, 255];
            let n = usize::from(i - 16);
            (levels[n / 36] << 16) | (levels[n / 6 % 6] << 8) | levels[n % 6]
        }
        Color::Indexed(i) => u32::from(i - 232) * 0x0a0a0a + 0x080808,
        Color::Rgb(r, g, b) => u32::from_le_bytes([b, g, r, 0]),
    };
    // The VGA bright palette adds one third of full intensity. Saturate
    // individual channels for colours outside that palette.
    if bright {
        let [b, g, r, _] = rgb.to_le_bytes();
        u32::from_le_bytes([
            b.saturating_add(85),
            g.saturating_add(85),
            r.saturating_add(85),
            0,
        ])
    } else {
        rgb
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Paint {
    ch: char,
    fg: u32,
    bg: u32,
    underline: bool,
    cursor: CursorShape,
}

impl Paint {
    fn new(cell: Cell, term: &Terminal, format: PixelFormat, cursor: CursorShape) -> Self {
        let s = cell.style;
        let underline = s.has(Style::UNDERLINE);
        let ink = if s.has(Style::DIM) {
            Color::Indexed(term.dim)
        } else if underline {
            term.underline.map(Color::Indexed).unwrap_or(s.fg)
        } else if s.has(Style::ITALIC) {
            Color::Indexed(2)
        } else {
            s.fg
        };
        let mut fg = format.pack(rgb(ink, term, s.has(Style::BOLD)));
        let mut bg = format.pack(rgb(s.bg, term, s.has(Style::BLINK)));
        if s.has(Style::REVERSE) ^ term.reverse {
            core::mem::swap(&mut fg, &mut bg);
        }
        Self {
            ch: cell.ch,
            fg,
            bg,
            underline,
            cursor,
        }
    }
}

fn bitmap<'a>(font: &Font<'a>, ch: char) -> &'a [u8] {
    font.glyph(ch)
        .or_else(|| font.glyph('�'))
        .or_else(|| font.glyph('?'))
        .unwrap_or_default()
}

/// Retains the last painted cells for one surface. Comparing resolved colours
/// also catches palette changes and changes to reverse video. Scrolling moves
/// text in the terminal only. Each displaced cell is compared at its new address.
pub struct Renderer<'a> {
    font: Font<'a>,
    format: PixelFormat,
    last: Vec<Paint>,
    cols: usize,
    ascii: Vec<&'a [u8]>,
    glyphs: Vec<&'a [u8]>,
    pixels: Vec<u32>,
}

impl<'a> Renderer<'a> {
    pub fn new(font: Font<'a>, format: PixelFormat) -> Self {
        let ascii = (0u8..128).map(|b| bitmap(&font, b as char)).collect();
        Self {
            ascii,
            font,
            format,
            last: Vec::new(),
            cols: 0,
            glyphs: Vec::new(),
            pixels: Vec::new(),
        }
    }

    /// Force a full repaint after replacing the surface or losing its contents.
    pub fn invalidate(&mut self) {
        self.last.clear();
    }

    /// Draw the latest viewport. Scratch space grows with the grid and is reused.
    pub fn draw(&mut self, term: &Terminal, surface: &mut impl Surface) {
        let cols = term.cols();
        let size = cols * term.rows();
        let full = self.cols != cols || self.last.len() != size;
        let width = self.font.width();
        let height = self.font.height();
        let (cx, cy, shape) = term.cursor();
        if full {
            self.cols = cols;
            self.last.resize(
                size,
                Paint::new(term.row(0)[0], term, self.format, CursorShape::Hidden),
            );
            self.pixels.resize(cols * width, 0);
        }
        for y in 0..term.rows() {
            let row = term.row(y);
            let last = &mut self.last[y * cols..(y + 1) * cols];
            let mut start = 0;
            for (x, &cell) in row.iter().enumerate() {
                let cursor = if x == cx && y == cy {
                    shape
                } else {
                    CursorShape::Hidden
                };
                let paint = Paint::new(cell, term, self.format, cursor);
                if full || last[x] != paint {
                    last[x] = paint;
                    let bits = if cell.ch.is_ascii() {
                        self.ascii[cell.ch as usize]
                    } else {
                        bitmap(&self.font, cell.ch)
                    };
                    self.glyphs.push(bits);
                    if x + 1 < cols {
                        continue;
                    }
                }
                // An unchanged cell or the right edge ends a damaged run.
                if !self.glyphs.is_empty() {
                    let run = &last[start..start + self.glyphs.len()];
                    let pixels = &mut self.pixels[..run.len() * width];
                    for scan in 0..height {
                        for ((paint, bitmap), out) in run
                            .iter()
                            .zip(&self.glyphs)
                            .zip(pixels.chunks_exact_mut(width))
                        {
                            paint.scanline(bitmap, scan, height, out);
                        }
                        surface.row(y * height + scan, start * width, pixels);
                    }
                    self.glyphs.clear();
                }
                start = x + 1;
            }
        }
    }
}

impl Paint {
    fn scanline(&self, bitmap: &[u8], scan: usize, height: usize, out: &mut [u32]) {
        let width = out.len();
        // Both built-in fonts have whole bytes on every scanline.
        if self.cursor == CursorShape::Hidden && !self.underline && !bitmap.is_empty() {
            if width == 8 {
                expand(bitmap[scan], self.fg, self.bg, out);
                return;
            }
            if width == 16 {
                expand(bitmap[scan * 2], self.fg, self.bg, &mut out[..8]);
                expand(bitmap[scan * 2 + 1], self.fg, self.bg, &mut out[8..]);
                return;
            }
        }
        let stride = width.div_ceil(8);
        let from_bottom = height - scan;
        let line = height.div_ceil(16);
        let invert = match self.cursor {
            CursorShape::Hidden | CursorShape::Bar => false,
            CursorShape::Underline => from_bottom <= 2 * line,
            CursorShape::LowerThird => from_bottom <= height.div_ceil(3),
            CursorShape::LowerHalf => from_bottom <= height.div_ceil(2),
            CursorShape::TwoThirds => from_bottom <= height - height / 3,
            CursorShape::Block => true,
        };
        let (fg, bg) = if invert {
            (self.bg, self.fg)
        } else {
            (self.fg, self.bg)
        };
        if self.underline && from_bottom > line && from_bottom <= 2 * line {
            out.fill(fg);
        } else if bitmap.is_empty() {
            out.fill(bg);
        } else {
            let offset = scan * stride;
            for (&bits, part) in bitmap[offset..offset + stride]
                .iter()
                .zip(out.chunks_mut(8))
            {
                expand(bits, fg, bg, part);
            }
        }
        if self.cursor == CursorShape::Bar {
            for pixel in &mut out[..width.div_ceil(8)] {
                *pixel = if *pixel == fg { bg } else { fg };
            }
        }
    }
}

#[inline]
fn expand(bits: u8, fg: u32, bg: u32, out: &mut [u32]) {
    for (i, pixel) in out.iter_mut().enumerate() {
        *pixel = if bits & (128 >> i) != 0 { fg } else { bg };
    }
}

/// Clear the display and draw white text on dark blue without using the
/// allocator or terminal state. The small built-in PSF starts with ASCII in
/// codepoint order. Unknown glyphs use '?'. Long lines wrap. Of more rows than
/// fit, the last ones show.
pub fn panic_screen(
    surface: &mut impl Surface,
    format: PixelFormat,
    width: usize,
    height: usize,
    text: &str,
) {
    let fg = format.pack(0xffffff);
    let bg = format.pack(0x000055);
    let mut pixels = [bg; 256];
    for y in 0..height {
        for x in (0..width).step_by(pixels.len()) {
            surface.row(y, x, &pixels[..(width - x).min(pixels.len())]);
        }
    }
    let (cols, rows) = (width / 8, height / 16);
    if cols == 0 {
        return;
    }
    let last = lay_out(text, cols, |_, _, _| ());
    let hidden = (last + 1).saturating_sub(rows);
    lay_out(text, cols, |ch, x, y| {
        let Some(y) = y.checked_sub(hidden).filter(|&y| y < rows) else {
            return;
        };
        let ascii = if (' '..='~').contains(&ch) {
            ch as usize
        } else {
            b'?' as usize
        };
        let offset = 32 + (ascii - 32) * 16;
        for (scan, &bits) in SMALL[offset..offset + 16].iter().enumerate() {
            expand(bits, fg, bg, &mut pixels[..8]);
            surface.row(y * 16 + scan, x * 8, &pixels[..8]);
        }
    });
}

/// Tell `place` the column and row of each character, and return the last row.
fn lay_out(text: &str, cols: usize, mut place: impl FnMut(char, usize, usize)) -> usize {
    let (mut x, mut y) = (0, 0);
    for ch in text.trim_end().chars() {
        match ch {
            '\r' => x = 0,
            '\n' => (x, y) = (0, y + 1),
            '\t' => x = (x / 8 + 1) * 8,
            _ => {
                if x >= cols {
                    (x, y) = (0, y + 1);
                }
                place(ch, x, y);
                x += 1;
            }
        }
    }
    y
}
