//! Reads the text off a picture of a machine's screen, by the glyphs of the
//! font it is in.

use std::fs;
use std::path::Path;

use screen::{Font, SMALL};

/// What stands for a place that holds no character of the font.
const UNKNOWN: char = '\u{fffd}';

/// The text in the PPM picture `file`, in white and in the small font, a line
/// for each row of it. Spaces at the end of a row are left out.
pub(crate) fn read_text(file: &Path) -> Result<String, String> {
    let picture = fs::read(file).map_err(|err| format!("no picture of the screen: {err}"))?;
    text_of(&picture).ok_or_else(|| format!("{} is no PPM picture", file.display()))
}

/// Read the foreground colors of a text console on a black background.
pub(crate) fn read_console(file: &Path) -> Result<String, String> {
    let picture = fs::read(file).map_err(|err| format!("no picture of the screen: {err}"))?;
    recognize(&picture, console_ink).ok_or_else(|| format!("{} is no PPM picture", file.display()))
}

fn console_ink(pixel: &[u8; 3]) -> bool {
    pixel.iter().any(|&component| component >= 128)
}

fn text_of(picture: &[u8]) -> Option<String> {
    recognize(picture, |pixel| *pixel == [0xff; 3])
}

fn recognize(picture: &[u8], ink: fn(&[u8; 3]) -> bool) -> Option<String> {
    // The format, the width, the height and the most of a color, each before
    // a space, then three bytes for each pixel.
    let mut parts = picture.splitn(5, |byte| byte.is_ascii_whitespace());
    let mut part = || parts.next();
    if part()? != b"P6" {
        return None;
    }
    let mut number = || str::from_utf8(part()?).ok()?.parse::<usize>().ok();
    let (width, height, _) = (number()?, number()?, number()?);
    let pixels = part()?.as_chunks::<3>().0;
    if pixels.len() < width * height {
        return None;
    }

    let font = Font::parse(SMALL)?;
    let read = |row: usize, column: usize| {
        let bits = (0..font.height()).map(|y| {
            let start = (row * font.height() + y) * width + column * font.width();
            pixels[start..start + font.width()]
                .iter()
                .fold(0, |bits, pixel| bits << 1 | u8::from(ink(pixel)))
        });
        (' '..='~')
            .find(|&ch| {
                font.glyph(ch)
                    .is_some_and(|glyph| bits.clone().eq(glyph.iter().copied()))
            })
            .unwrap_or(UNKNOWN)
    };
    let mut text = String::new();
    for row in 0..height / font.height() {
        let line: String = (0..width / font.width()).map(|at| read(row, at)).collect();
        text.push_str(line.trim_end());
        text.push('\n');
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use screen::{panic_screen, PixelFormat, Surface};

    struct Picture(Vec<u8>);

    const WIDTH: usize = 100;
    const HEIGHT: usize = 40;
    const HEAD: &[u8] = b"P6\n100 40\n255\n";

    impl Surface for Picture {
        fn row(&mut self, y: usize, x: usize, pixels: &[u32]) {
            for (at, pixel) in pixels.iter().enumerate() {
                let [b, g, r, _] = pixel.to_le_bytes();
                let start = HEAD.len() + (y * WIDTH + x + at) * 3;
                self.0[start..start + 3].copy_from_slice(&[r, g, b]);
            }
        }
    }

    #[test]
    fn first_glyph_during_and_after_a_repaint() {
        use screen::{Renderer, Terminal};

        struct Capture {
            picture: Picture,
            halfway: Option<String>,
        }

        impl Surface for Capture {
            fn row(&mut self, row: usize, column: usize, pixels: &[u32]) {
                self.picture.row(row, column, pixels);
                if row == 7 {
                    self.halfway = recognize(&self.picture.0, console_ink);
                }
            }
        }

        let mut capture = Capture {
            picture: Picture([HEAD, &[0; WIDTH * HEIGHT * 3]].concat()),
            halfway: None,
        };
        let font = Font::parse(SMALL).unwrap();
        let mut renderer = Renderer::new(font, PixelFormat::Bgrx);
        let mut terminal = Terminal::new(12, 2, 0);
        terminal.write(b"\x1b[?25l pitaph");
        renderer.draw(&terminal, &mut capture);
        capture.halfway = None;
        terminal.write(b"\rE");
        renderer.draw(&terminal, &mut capture);
        assert_eq!(capture.halfway.as_deref(), Some("�pitaph\n\n"));
        let complete = recognize(&capture.picture.0, console_ink);
        assert_eq!(complete.as_deref(), Some("Epitaph\n\n"));
    }

    #[test]
    fn text_comes_back_off_a_picture() {
        let mut picture = Picture([HEAD, &[0; WIDTH * HEIGHT * 3]].concat());
        let text = "left out\nCPU 1:\n  ~{0x1f}";
        panic_screen(&mut picture, PixelFormat::Bgrx, WIDTH, HEIGHT, text);
        assert_eq!(text_of(&picture.0).as_deref(), Some("CPU 1:\n  ~{0x1f}\n"));
        picture.0.pop();
        assert_eq!(text_of(&picture.0), None);
    }
}
