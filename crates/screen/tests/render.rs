use screen::{panic_screen, Font, PixelFormat, Renderer, Surface, Terminal, LARGE, SMALL};

struct Memory {
    width: usize,
    pixels: Vec<u32>,
    runs: Vec<(usize, usize, usize)>,
}

impl Memory {
    fn new(width: usize, height: usize) -> Self {
        Self {
            width,
            pixels: vec![u32::MAX; width * height],
            runs: Vec::new(),
        }
    }
    fn image(&self) -> String {
        let mut s = String::new();
        for row in self.pixels.chunks(self.width) {
            for &pixel in row {
                s.push(match pixel {
                    0 => '.',
                    0xaaaaaa => '#',
                    _ => panic!("unexpected {pixel:#x}"),
                });
            }
            s.push('\n');
        }
        s
    }
}

impl Surface for Memory {
    fn row(&mut self, y: usize, x: usize, pixels: &[u32]) {
        assert!(x + pixels.len() <= self.width);
        let offset = y * self.width + x;
        self.pixels[offset..offset + pixels.len()].copy_from_slice(pixels);
        self.runs.push((y, x, pixels.len()));
    }
}

#[test]
fn golden() {
    for (file, cols, input, expected) in [
        (
            SMALL,
            3,
            "A\x1b[4m┌\x1b[0;7m█",
            include_str!("console16.txt"),
        ),
        (LARGE, 2, "é→", include_str!("console32.txt")),
    ] {
        let mut t = Terminal::new(cols, 1, 0);
        t.write(b"\x1b[?25l");
        t.write(input.as_bytes());
        let font = Font::parse(file).unwrap();
        let mut memory = Memory::new(font.width() * cols, font.height());
        Renderer::new(font, PixelFormat::Bgrx).draw(&t, &mut memory);
        assert_eq!(memory.image(), expected);
    }
}

#[test]
fn damage() {
    let mut t = Terminal::new(6, 3, 5);
    let mut memory = Memory::new(48, 48);
    let mut r = Renderer::new(Font::parse(SMALL).unwrap(), PixelFormat::Bgrx);
    t.write(b"\x1b[?25l");
    r.draw(&t, &mut memory);
    assert_eq!(memory.runs.len(), 48);
    memory.runs.clear();
    t.write(b"abc\r\x1b[K");
    r.draw(&t, &mut memory);
    assert!(memory.runs.is_empty());
    t.write(b" AB  X");
    r.draw(&t, &mut memory);
    assert_eq!(memory.runs.len(), 32);
    for y in 0..16 {
        assert_eq!(memory.runs[y], (y, 8, 16));
        assert_eq!(memory.runs[16 + y], (y, 40, 8));
    }
    memory.runs.clear();
    t.write(b"\x1b[?25h\x1b[?8c");
    r.draw(&t, &mut memory);
    assert_eq!(memory.runs.len(), 16);
    t.write(b"\r\nline 2\r\nline 3\r\nline 4");
    for offset in [0, 1, 0] {
        t.scrollback(offset);
        r.draw(&t, &mut memory);
        let mut clean = Memory::new(48, 48);
        r.invalidate();
        r.draw(&t, &mut clean);
        assert_eq!(clean.pixels, memory.pixels);
    }
}

#[test]
fn palette() {
    let mut t = Terminal::new(4, 1, 0);
    let mut memory = Memory::new(32, 16);
    let mut r = Renderer::new(Font::parse(SMALL).unwrap(), PixelFormat::Bgrx);
    t.write(b"\x1b[?25l\x1b[41m \x1b[5m \x1b[0;1;31;7m \x1b[0;48;2;1;2;3m ");
    r.draw(&t, &mut memory);
    assert_eq!(memory.pixels[0], 0xaa0000);
    assert_eq!(memory.pixels[8], 0xff5555);
    assert_eq!(memory.pixels[16], 0xff5555);
    assert_eq!(memory.pixels[24], 0x010203);
    memory.runs.clear();
    t.write(b"\x1b]P112abEF");
    r.draw(&t, &mut memory);
    assert_eq!(memory.runs.len(), 16);
    assert_eq!(memory.pixels[0], 0x12abef);
    t.write(b"\x1b]R");
    r.draw(&t, &mut memory);
    assert_eq!(memory.pixels[0], 0xaa0000);
}

#[test]
fn formats() {
    assert_eq!(PixelFormat::Rgbx.pack(0x123456), 0x563412);
    assert_eq!(PixelFormat::Bgrx.pack(0x123456), 0x123456);
    let rgb565 = PixelFormat::Masks {
        red: 0xf800,
        green: 0x7e0,
        blue: 0x1f,
    };
    assert_eq!(rgb565.pack(0xff8000), 0xfc00);
    let split = PixelFormat::Masks {
        red: 5,
        green: 0x22,
        blue: 0,
    };
    assert_eq!(split.pack(0x80ffff), 0x26);
}

#[test]
fn panic_text_wraps_and_shows_its_end() {
    let mut memory = Memory::new(19, 33);
    panic_screen(&mut memory, PixelFormat::Bgrx, 19, 33, "hidden\nABé\n");
    let mut t = Terminal::new(2, 2, 0);
    t.write(b"\x1b[?25l\x1b[97;48;2;0;0;85mAB? ");
    let mut reference = Memory::new(19, 33);
    reference.pixels.fill(0x55);
    Renderer::new(Font::parse(SMALL).unwrap(), PixelFormat::Bgrx).draw(&t, &mut reference);
    assert_eq!(memory.pixels, reference.pixels);
}

#[test]
fn bright_background_and_cursor_shape() {
    let mut t = Terminal::new(2, 1, 0);
    let mut memory = Memory::new(16, 16);
    let mut r = Renderer::new(Font::parse(SMALL).unwrap(), PixelFormat::Bgrx);
    t.write(b"\x1b[5;48;2;255;0;5m \x1b[?4c");
    r.draw(&t, &mut memory);
    assert_eq!(memory.pixels[0], 0xff555a);
    assert_eq!(memory.pixels[7 * 16 + 8], 0);
    assert_eq!(memory.pixels[8 * 16 + 8], 0xaaaaaa);
    t.write(b"\x1b[?1c");
    r.draw(&t, &mut memory);
    assert_eq!(memory.pixels[8 * 16 + 8], 0);
}
