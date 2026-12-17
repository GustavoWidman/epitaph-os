//! Run with cargo bench -p screen --bench console.
use screen::{Font, PixelFormat, Renderer, Surface, Terminal, LARGE, SMALL};
use std::{hint::black_box, time::Instant};

struct Memory(Vec<u32>);
impl Surface for Memory {
    fn row(&mut self, y: usize, x: usize, pixels: &[u32]) {
        let offset = y * 3840 + x;
        self.0[offset..offset + pixels.len()].copy_from_slice(pixels);
    }
}

fn median(mut run: impl FnMut()) -> f64 {
    run();
    let mut times = [0.; 11];
    for time in &mut times {
        let start = Instant::now();
        run();
        *time = start.elapsed().as_secs_f64();
    }
    times.sort_by(f64::total_cmp);
    times[5]
}

fn main() {
    let line =
        b"0123456789 The quick brown fox jumps over the lazy dog. ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut t = Terminal::new(120, 40, 512);
    for bytes in [
        line.repeat(100_000),
        [line.as_slice(), b"\r\n"].concat().repeat(100_000),
    ] {
        let seconds = median(|| {
            t.write(black_box(&bytes));
            black_box(&t);
        });
        println!(
            "ASCII ({} bytes) {:.1} MB/s",
            bytes.len(),
            bytes.len() as f64 / seconds / 1e6
        );
    }
    let mut memory = Memory(vec![0; 3840 * 2160]);
    for file in [SMALL, LARGE] {
        let font = Font::parse(file).unwrap();
        let (w, h) = (font.width(), font.height());
        let mut t = Terminal::new(3840 / w, 2160 / h, 0);
        t.write(&line.repeat(1000));
        let mut r = Renderer::new(font, PixelFormat::Bgrx);
        let seconds = median(|| {
            r.invalidate();
            r.draw(black_box(&t), &mut memory);
            black_box(&memory);
        });
        println!(
            "{}x{} pixels, {w}x{h} font: {:.3} ms",
            t.cols() * w,
            t.rows() * h,
            seconds * 1000.
        );
    }
}
