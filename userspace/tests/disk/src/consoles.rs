//! What programs change of the virtual consoles, which goes on under the next
//! kernel while nobody has one open.

use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use cases::identity::{expect, must};
use cases::namespaces::with_sys;
use cases::pty::{control, O_NOCTTY};
use cases::raw::ENOSYS;

const KDGETLED: u64 = 0x4b31;
const KDSETLED: u64 = 0x4b32;
const KDGKBMODE: u64 = 0x4b44;
const KDSKBMODE: u64 = 0x4b45;
const KDGKBENT: u64 = 0x4b46;
const KDSKBENT: u64 = 0x4b47;
const KDGKBSENT: u64 = 0x4b48;
const KDSKBSENT: u64 = 0x4b49;
const KDKBDREP: u64 = 0x4b52;
const KDGKBMETA: u64 = 0x4b62;
const KDSKBMETA: u64 = 0x4b63;
const KDGKBLED: u64 = 0x4b64;
const KDSKBLED: u64 = 0x4b65;
const GIO_CMAP: u64 = 0x4b70;
const PIO_CMAP: u64 = 0x4b71;
const KDFONTOP: u64 = 0x4b72;
const KDGKBDIACRUC: u64 = 0x4bfa;
const KDSKBDIACRUC: u64 = 0x4bfb;
const VT_ACTIVATE: u64 = 0x5606;

/// Names the console in front.
const FRONT: &str = "/sys/class/tty/tty0/active";
/// The one that ends up in front, which nobody else uses.
const CONSOLE: u64 = 5;
/// The key A without a modifier, which has the symbol of a Q then.
const KEY: [u8; 2] = [0, 30];
const Q: u16 = 0xb00 | b'q' as u16;
const TEXT: &[u8] = b"next\0";
/// How long a key is held before it repeats, and from one time to the next.
const REPEAT: [u32; 2] = [400, 50];
const ACCENT: [u32; 3] = [0x22, 0x73, 0xdf];
/// `K_XLATE`, `K_METABIT`, Num locked from the start, and the lamps of Scroll
/// and Caps on.
const MODE: u64 = 1;
const META: u64 = 3;
const LOCKS: u64 = 0x22;
const LAMPS: u64 = 5;
const GLYPHS: usize = 256;
const HEIGHT: usize = 12;

/// `struct console_font_op`.
#[repr(C)]
struct FontOp {
    op: u32,
    flags: u32,
    width: u32,
    height: u32,
    count: u32,
    data: *mut u8,
}

impl FontOp {
    const SET_TALL: u32 = 4;
    const GET_TALL: u32 = 5;

    fn new(op: u32, data: &mut [u8]) -> FontOp {
        FontOp {
            op,
            flags: 0,
            width: 8,
            height: HEIGHT as u32,
            count: GLYPHS as u32,
            data: data.as_mut_ptr(),
        }
    }
}

struct Console(File);

impl Console {
    fn open() -> Console {
        let mut options = OpenOptions::new();
        let options = options.read(true).write(true);
        let options = options.custom_flags(O_NOCTTY as i32);
        let path = format!("/dev/tty{CONSOLE}");
        Console(must(options.open(&path), &path))
    }

    fn ask(&self, request: u64, arg: u64) -> Result<u64, i32> {
        control(self.0.as_raw_fd(), request, arg)
    }

    fn set(&self, request: u64, arg: u64) {
        must(self.ask(request, arg), &format!("request {request:#x}"));
    }

    /// Has the kernel read or write `value`.
    fn pass<T>(&self, request: u64, value: &mut T) {
        self.set(request, &raw mut *value as u64);
    }

    fn number(&self, request: u64) -> u64 {
        let mut value = 0u32;
        self.pass(request, &mut value);
        value.into()
    }
}

fn glyphs() -> Vec<u8> {
    (0..GLYPHS * HEIGHT).map(|at| (at * 7) as u8).collect()
}

fn palette() -> [u8; 48] {
    std::array::from_fn(|at| at as u8 * 5)
}

pub fn change() {
    let console = Console::open();
    let [low, high] = Q.to_ne_bytes();
    console.pass(KDSKBENT, &mut [KEY[0], KEY[1], low, high]);
    let mut text = [0u8; 513];
    text[1..][..TEXT.len()].copy_from_slice(TEXT);
    console.pass(KDSKBSENT, &mut text);
    console.pass(KDKBDREP, &mut REPEAT.clone());
    console.pass(KDSKBDIACRUC, &mut [1, ACCENT[0], ACCENT[1], ACCENT[2]]);
    console.set(KDSKBMODE, MODE);
    console.set(KDSKBMETA, META);
    console.set(KDSKBLED, LOCKS);
    console.set(KDSETLED, LAMPS);
    console.pass(PIO_CMAP, &mut palette());
    let mut data = glyphs();
    let mut font = FontOp::new(FontOp::SET_TALL, &mut data);
    let set = console.ask(KDFONTOP, &raw mut font as u64);
    // Without a screen there is no font.
    if set != Err(ENOSYS) {
        must(set, "KDFONTOP");
    }
    console.set(VT_ACTIVATE, CONSOLE);
}

pub fn check() {
    with_sys(|| {
        let front = must(fs::read_to_string(FRONT), FRONT);
        expect(front, format!("tty{CONSOLE}\n"), "the console in front");
    });
    let console = Console::open();
    let mut entry = [KEY[0], KEY[1], 0, 0];
    console.pass(KDGKBENT, &mut entry);
    let symbol = u16::from_ne_bytes([entry[2], entry[3]]);
    expect(symbol, Q, "the symbol of a key");
    let mut text = [0u8; 513];
    console.pass(KDGKBSENT, &mut text);
    expect(&text[1..][..TEXT.len()], TEXT, "the text of a key");
    // Zeros change nothing.
    let mut repeat = [0u32; 2];
    console.pass(KDKBDREP, &mut repeat);
    expect(repeat, REPEAT, "how keys repeat");
    let mut accents = [0u32; 1 + 3 * 256];
    console.pass(KDGKBDIACRUC, &mut accents);
    expect(accents[0], 1, "accents");
    expect(&accents[1..4], &ACCENT[..], "an accent");
    expect(console.number(KDGKBMODE), MODE, "the mode of the keyboard");
    expect(console.number(KDGKBMETA), META, "what Meta sends");
    expect(console.number(KDGKBLED), LOCKS, "what is locked");
    expect(console.number(KDGETLED), LAMPS, "the lamps");
    let mut colors = [0u8; 48];
    console.pass(GIO_CMAP, &mut colors);
    expect(colors, palette(), "the colors");
    let mut data = vec![0; GLYPHS * HEIGHT];
    let mut font = FontOp::new(FontOp::GET_TALL, &mut data);
    match console.ask(KDFONTOP, &raw mut font as u64) {
        Err(ENOSYS) => {}
        got => {
            must(got, "KDFONTOP");
            let size = [font.width, font.height, font.count];
            expect(size, [8, HEIGHT as u32, GLYPHS as u32], "the font");
            expect(data == glyphs(), true, "the characters of the font");
        }
    }
}
