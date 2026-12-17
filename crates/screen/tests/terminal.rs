use screen::{Color, CursorShape, Style, Terminal};

fn text(t: &Terminal) -> String {
    (0..t.rows())
        .map(|y| {
            t.row(y)
                .iter()
                .map(|c| c.ch)
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
        .trim_end()
        .to_owned()
}

#[test]
fn controls() {
    for (input, expected) in [
        ("abcdefg", "abcdef\ng"),
        ("abcdef\r\nx", "abcdef\nx"),
        ("abcdef\x1b[?7lgh", "abcdeh"),
        ("abc\x1b[2D\x1b[2@X", "aX bc"),
        ("abcde\r\x1b[2P", "cde"),
        ("abcde\r\x1b[4hXY", "XYabcd"),
        ("abc\r\x1b[2X", "  c"),
        ("foo\r\nbar\x1b[1;2H\x1b[J", "f"),
        ("foo\r\nbar\x1b[2;2H\x1b[1J", "\n  r"),
        ("a\r\nb\r\nc\r\nd\x1b[2;3r\x1b[3;1H\nE", "a\nc\nE\nd"),
        ("a\r\nb\r\nc\r\nd\x1b[2;3r\x1b[2;1H\x1bM", "a\n\nb\nd"),
        ("a\r\nb\r\nc\x1b[2;1H\x1b[L", "a\n\nb\nc"),
        ("a\r\nb\r\nc\x1b[2;1H\x1b[M", "a\nc"),
        ("abc\x1b[3g\x1bH\r\t!", "abc!"),
        ("a\x1b7b\x1b[3;2Hc\x1b8d", "ad\n\n c"),
        ("\x1b[2;3r\x1b[?6hA\x1b[999BB", "\nA\n B"),
        ("a\x1b[?1049hB\x1b[?1049lC", "aC"),
        ("a\x1b[?1000;1006;2004hB\x1b[?2004lC", "aBC"),
        ("\x1b(0lqk\x1b(Bx\x0ex\x0fq", "┌─┐x│q"),
        ("\x1b[31\x18Z\x1b[[A\x1b]0;title\x07a", "Za"),
        ("ab\x1b[1\rCX", "aX"),
        ("abcde界x", "abcde\n界 x"),
        ("界\r\x1b[CX", " X"),
        ("界界\r\x1b[P", " 界"),
        ("a\x1b[20h\nb", "a\nb"),
        ("a\x1b[999999999999999999;9999999H!", "a\n\n\n     !"),
    ] {
        for chunk in [1, 3, usize::MAX] {
            let mut t = Terminal::new(6, 4, 2);
            for bytes in input.as_bytes().chunks(chunk) {
                t.write(bytes);
            }
            assert_eq!(text(&t), expected, "{input:?}");
        }
    }
}

#[test]
fn encoding() {
    let mut t = Terminal::new(40, 2, 0);
    t.write(b"\xe2\x82X\xf0\x80\xff\x1b[11m\xda\xc4\xbf\x1b[10m\x1b%@\xe9\x1b%G\xe2");
    t.write(b"\x82\xac\xf0\x90");
    t.finish();
    assert_eq!(text(&t), "�X���┌─┐é€�");
}

#[test]
fn attributes_and_reports() {
    let mut t = Terminal::new(12, 6, 0);
    t.write(b"\x1b[1;4;5;7;38;2;1;2;3;48;5;200mA\x1b7\x1b[0mB\x1b8C\x1b[mD");
    let s = t.row(0)[1].style;
    assert_eq!(s, t.row(0)[0].style);
    assert_eq!(s.fg, Color::Rgb(1, 2, 3));
    assert_eq!(s.bg, Color::Indexed(200));
    for flag in [Style::BOLD, Style::UNDERLINE, Style::BLINK, Style::REVERSE] {
        assert!(s.has(flag));
    }
    assert_eq!(t.row(0)[2].style, Style::default());
    t.write(b"\x1b[5n\x1b[6n\x1b[c\x1bZ\x1b[3;6r\x1b[?6h\x1b[2;5H\x1b[6n\x1b[?8c");
    assert_eq!(
        t.take_replies(),
        b"\x1b[0n\x1b[1;4R\x1b[?6c\x1b[?6c\x1b[2;5R"
    );
    assert!(t.take_replies().is_empty());
    assert_eq!(t.cursor(), (4, 3, CursorShape::Block));
}

#[test]
fn scrollback() {
    let mut t = Terminal::new(4, 2, 3);
    t.write(b"1\r\n2\r\n3\r\n4");
    t.scrollback(1);
    assert_eq!(text(&t), "2\n3");
    t.write(b"\r\n5\r\n6");
    assert_eq!(text(&t), "2\n3");
    assert_eq!(t.history_len(), 3);
    t.write(b"\x1b[?1049hAA\r\nBB\r\nCC");
    assert_eq!(t.history_len(), 0);
    assert_eq!(text(&t), "BB\nCC");
    t.resize(3, 2);
    t.write(b"\x1b[?1049l");
    assert_eq!(text(&t), "2\n3");
    t.scrollback(0);
    assert_eq!(text(&t), "5\n6");
    t.write(b"\x1b[3J");
    assert_eq!(t.history_len(), 0);
    assert_eq!(text(&t), "");
}

#[test]
fn sessions() {
    for (bytes, expected) in [
        (
            include_bytes!("sessions/vim.vt").as_slice(),
            include_str!("sessions/vim.txt"),
        ),
        (
            include_bytes!("sessions/htop.vt").as_slice(),
            include_str!("sessions/htop.txt"),
        ),
        (
            include_bytes!("sessions/less.vt").as_slice(),
            include_str!("sessions/less.txt"),
        ),
    ] {
        for chunk in [1, 17, bytes.len()] {
            let mut t = Terminal::new(64, 16, 12);
            for part in bytes.chunks(chunk) {
                t.write(part);
            }
            assert_eq!(text(&t), expected.trim_end());
        }
    }
}

#[test]
fn random_streams() {
    let mut seed = 12345u32;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed as usize
    };
    let mut t = Terminal::new(10, 5, 4);
    for i in 0..100_000 {
        let b = random() as u8;
        match random() % 37 {
            0 => t.write(b"\x1b[?1049h"),
            1 => t.write(b"\x1b[?1049l"),
            2 => t.write("界".as_bytes()),
            3 => t.write(&[27, b'[', b'9', b]),
            4 => t.scrollback(random()),
            5 => t.write(b"\x1b[4h"),
            _ => t.write(&[b]),
        }
        if i < 20_000 {
            t.resize(random() % 15, random() % 8);
        }
        let (x, y, _) = t.cursor();
        assert!(x < t.cols() && y < t.rows());
        for y in 0..t.rows() {
            let row = t.row(y);
            assert_eq!(row.len(), t.cols());
            for (x, c) in row.iter().enumerate() {
                assert_eq!(c.width == 0, x > 0 && row[x - 1].width == 2);
                assert!(c.width != 2 || x + 1 < row.len());
            }
        }
    }
}

#[test]
fn console_character_sets() {
    let mut t = Terminal::new(4, 3, 1);
    t.write(b"\x1b[11m\x10\x11\x18\x19\x1b[10m");
    assert_eq!(text(&t), "►◄↑↓");
    t.write(b"\x1b[2;3r\x1b[?6h\x1b#8");
    assert_eq!(text(&t), "EEEE\nEEEE\nEEEE");
    assert_eq!(t.cursor(), (0, 1, CursorShape::Underline));
    for b in 0..=255 {
        t.write(b"\x1b[11m");
        t.write(&[b]);
        t.write(b"\x1b[10m");
    }
}

#[test]
fn recycled_lines_use_the_current_erase_colour() {
    let mut t = Terminal::new(8, 2, 1);
    t.write(b"abc\r\nxyz\x1b[42m\r\n\r\n");
    t.resize(12, 2);
    t.write(b"\r\n\x1b[44m\r\n");
    for (y, bg) in [(0, 2), (1, 4)] {
        for c in t.row(y) {
            assert_eq!(c.ch, ' ');
            assert_eq!(c.style.bg, Color::Indexed(bg));
        }
    }
}

#[test]
fn snapshot_keeps_viewport_when_output_continues() {
    let mut live = Terminal::new(5, 2, 10);
    live.write(b"first\r\nnext\r\nlast");
    live.scrollback(1);
    let mut frame = Terminal::new(1, 1, 0);
    live.snapshot(&mut frame);
    live.scrollback(0);
    live.write(b"!");
    assert_eq!(text(&frame), "first\nnext");
    assert_eq!(frame.cursor().2, CursorShape::Hidden);
    live.snapshot(&mut frame);
    assert_eq!(text(&frame), "next\nlast!");
    assert_eq!(frame.cursor(), live.cursor());
}

#[test]
fn palette_and_loaded_glyphs() {
    let mut terminal = Terminal::new(2, 1, 0);
    terminal.set_palette([7; 48]);
    assert_eq!(terminal.palette(), [7; 48]);
    let font = screen::Font::bitmap(8, 2, &[1, 2, 3, 4], &[[65, 1]]).unwrap();
    assert_eq!(font.glyph('A'), Some(&[3, 4][..]));
    assert!(screen::Font::bitmap(0, 2, &[], &[]).is_none());
}

#[test]
fn dump_attributes_and_cursor() {
    let mut terminal = Terminal::new(4, 2, 0);
    terminal.write_cell(3, b'x', false);
    terminal.write_cell(3, 0x14, true);
    terminal.position(12, 13);
    assert_eq!(terminal.cursor().0, 3);
    let cell = terminal.dump_cell(3, false);
    assert_eq!(cell.attribute(), 0x14);
    assert_eq!(cell.ch, 'x');
    assert_eq!(cell.style.fg, Color::Indexed(1));
}
