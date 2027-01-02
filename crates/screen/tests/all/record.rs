//! A terminal that goes on from a record is the same one, wherever its output
//! was cut.

use handover::parts::{Screen, ScreenText};
use screen::{Copy, Terminal};

const HISTORY: usize = 5;

fn recorded(terminal: &Terminal) -> (Screen, Vec<ScreenText>) {
    let mut copy = Copy::default();
    let mut screen = loop {
        match terminal.recorded(&mut copy) {
            Some(screen) => break screen,
            None => copy.make_room(terminal.cols()).unwrap(),
        }
    };
    let mut texts = Vec::new();
    screen.terminal = 3;
    copy.put_into(&mut screen, &mut texts).unwrap();
    (screen, texts)
}

fn left((screen, texts): &(Screen, Vec<ScreenText>), history: usize) -> Terminal {
    assert!(texts.iter().all(|text| text.terminal == 3));
    assert!(texts.is_sorted_by_key(|text| text.is_hidden));
    let shown = texts.partition_point(|text| !text.is_hidden);
    Terminal::left(screen, texts.split_at(shown).into(), history).unwrap()
}

/// Lines out of sight, too.
fn assert_same(one: &mut Terminal, other: &mut Terminal, what: &str) {
    let size = |own: &Terminal| (own.cols(), own.rows(), own.history_len());
    assert_eq!(size(one), size(other), "{what}");
    assert_eq!(one.cursor(), other.cursor(), "{what}");
    assert_eq!(one.take_replies(), other.take_replies(), "{what}");
    assert_eq!(recorded(one), recorded(other), "{what}");
    let modes = |own: &Terminal| (own.keypad, own.application_cursor, own.mouse, own.bracketed);
    assert_eq!(modes(one), modes(other), "{what}");
    for y in 0..one.rows() {
        assert_eq!(one.row(y), other.row(y), "{what}, row {y}");
    }
}

fn cut_anywhere(input: &[u8], cols: usize, rows: usize) {
    for at in 0..=input.len() {
        let what = format!("{at} bytes of {:?}", String::from_utf8_lossy(input));
        let (before, after) = input.split_at(at);
        let mut old = Terminal::new(cols, rows, HISTORY);
        old.write(before);
        let mut new = left(&recorded(&old), HISTORY);
        new.set_palette(old.palette());
        old.take_replies();
        assert_same(&mut old, &mut new, &what);
        old.write(after);
        new.write(after);
        assert_eq!(old.palette(), new.palette(), "{what}");
        assert_same(&mut old, &mut new, &what);
        for own in [&mut old, &mut new] {
            own.scrollback(2);
            own.resize(cols + 3, rows - 1);
        }
        assert_same(&mut old, &mut new, &what);
    }
}

#[test]
fn it_goes_on_from_anywhere() {
    let inputs = [
        "",
        "one\r\ntwo\r\nthree\r\nfour\r\nfive\r\nsix\r\nseven\r\neight\r\nnine\r\nten",
        // A line that is full, one with blanks of a color, and wide ones.
        "abcdefgh\x1b[44m  \x1b[K\x1b[m\r\n\u{754c}\u{754c}x\x1b[31m\u{754c} \x1b[m\u{1f600}!",
        // The other page and back, with lines above the first.
        "a\r\nb\r\nc\r\nd\r\ne\x1b[1;32m\x1b7\x1b[?1049h\x1b[2;3Hvim\x1b[5;1Hx\r\ny\x1b[?1049lf\x1b8g",
        "\x1b[38;2;1;2;3;48;5;200mrgb\x1b[2;3;4;5;7mall\x1b[0;1mbold\x1b[8]\x1b[1;5]\x1b[2;3]",
        "\x1b[2;3r\x1b[?6hA\x1b[999BB\r\n\n\n\x1b[r",
        "\x1b(0lqk\x1b(Bx\x0ex\x1b)U\u{e9}\x0fq\x1b[11mab\x1b[12mc\x1b[10m",
        "\x1b]P1234567z\x1b]Rz\x1b]0;title\x07b\x1bPignored\x07c\x1b[[Ad",
        "\x1b[3g\x1b[4G\x1bH\r\ta\x1b[?7l0123456789\x1b[4h\x1b[20hx\ny",
        "\x1b=\x1b[?1;5;1000;2004;25h\x1b[?25l\x1b[?17c\x1b[5 q\x1b>\x1b[?5l",
        "\x1b[6n\x1b[c\x1b[5n\x1b%@\u{e9}\x1b%G\u{e9}\x1bc!",
    ];
    for input in inputs {
        cut_anywhere(input.as_bytes(), 10, 4);
    }
    cut_anywhere(b"\xe7\x95x\xf0\x9f\x98", 4, 3);
}

#[test]
fn it_goes_on_with_what_programs_drew() {
    for session in [
        include_bytes!("sessions/vim.vt").as_slice(),
        include_bytes!("sessions/htop.vt").as_slice(),
        include_bytes!("sessions/less.vt").as_slice(),
    ] {
        cut_anywhere(session, 60, 12);
    }
}

/// The parts of a long text have whole lines each.
#[test]
fn a_long_text_is_in_parts() {
    let mut old = Terminal::new(200, 50, 1000);
    for line in 0..2000 {
        let cells = (0..200).map(|x| format!("\x1b[3{}m{}", x % 7, line % 10));
        old.write(cells.collect::<String>().as_bytes());
    }
    let parts = recorded(&old);
    assert!(parts.1.len() > 1);
    let lines = parts.1.iter().map(|text| text.lines.len());
    assert_eq!(lines.sum::<usize>(), 1050);
    for text in &parts.1 {
        let cells: u32 = text.lines.iter().sum();
        let len = text.runs.len() * 11 + text.lines.len() * 4 + text.text.0.len();
        assert!(len < ScreenText::MOST + 200 * 12 + 4, "{len}");
        assert_eq!(text.text.0.len(), cells as usize);
    }
    assert_same(&mut old, &mut left(&parts, 1000), "a long text");
    // A kernel that keeps fewer lines has the last ones.
    let mut fewer = left(&parts, 100);
    assert_eq!(fewer.history_len(), 100);
    fewer.scrollback(100);
    old.scrollback(100);
    assert_eq!(fewer.row(0), old.row(0));
}

/// Whoever changes the character behind a wide one through a screen device
/// leaves a half of that.
#[test]
fn half_of_a_wide_character_takes_one_cell() {
    let mut old = Terminal::new(6, 2, 0);
    old.write("a\u{754c}b".as_bytes());
    old.write_cell(2, b'x', false);
    let new = left(&recorded(&old), 0);
    let cells = new.row(0).iter().map(|cell| (cell.ch, cell.width));
    let wanted = [
        ('a', 1),
        ('\u{754c}', 1),
        ('x', 1),
        ('b', 1),
        (' ', 1),
        (' ', 1),
    ];
    assert_eq!(cells.collect::<Vec<_>>(), wanted);
}
