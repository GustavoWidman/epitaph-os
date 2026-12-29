//! Keyboards without device I/O: Linux keyboard table lookups, composition and
//! scan codes, and the protocol of the PC's keyboard controller.
#![no_std]
#![forbid(unsafe_code)]
extern crate alloc;

pub mod i8042;
mod us;
use alloc::{boxed::Box, collections::BTreeMap, vec, vec::Vec};

mod symbol;
use symbol::*;

/// Secure attention binding. Changing either side requires CAP_SYS_ADMIN.
pub const K_SAK: u16 = SPECIAL | 15;

/// Encoding of keystrokes delivered to a Linux virtual console.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u32)]
pub enum Mode {
    /// Set 1 scan codes, with prefixes and break codes.
    Raw = 0,
    /// Translate key symbols to single bytes.
    Translated = 1,
    /// Linux key numbers with a release bit.
    MediumRaw = 2,
    /// Translate key symbols to UTF-8.
    #[default]
    Unicode = 3,
    /// Suppress tty input.
    Off = 4,
}

impl Mode {
    /// Decode the full KDSKBMODE argument before narrowing it.
    pub fn decode(value: u64) -> Option<Self> {
        [
            Self::Raw,
            Self::Translated,
            Self::MediumRaw,
            Self::Unicode,
            Self::Off,
        ]
        .into_iter()
        .find(|mode| *mode as u64 == value)
    }
}

/// Set the high bit on Meta characters.
pub const META_BIT: u32 = 3;
/// Prefix Meta characters with an escape byte.
pub const META_ESCAPE: u32 = 4;

/// Global keyboard tables, keyed by Linux modifier mask and input key code.
#[derive(Default)]
pub struct Tables {
    maps: BTreeMap<u8, Box<[u16; 256]>>,
    /// Strings for function and editing keys.
    pub functions: BTreeMap<u8, Vec<u8>>,
    /// Accent, base and result as Unicode scalars.
    pub accents: Vec<[u32; 3]>,
}

impl Tables {
    /// KDGKBENT distinguishes an absent map at index zero.
    pub fn get(&self, [table, key]: [u8; 2]) -> u16 {
        self.maps
            .get(&table)
            .map_or(if key == 0 { NO_MAP } else { HOLE }, |keys| {
                keys[key as usize]
            })
    }

    /// The tables that there are, with their modifier masks in rising order.
    pub fn maps(&self) -> impl ExactSizeIterator<Item = (u8, &[u16; 256])> {
        self.maps.iter().map(|(&table, keys)| (table, &**keys))
    }

    /// Has `keys` as a whole table.
    pub fn set_map(&mut self, table: u8, keys: [u16; 256]) {
        self.maps.insert(table, Box::new(keys));
    }

    /// KDSKBENT can also remove a whole table.
    pub fn set(&mut self, [table, key]: [u8; 2], value: u16) {
        if key == 0 && value == NO_MAP {
            self.maps.remove(&table);
        } else {
            self.maps
                .entry(table)
                .or_insert_with(|| Box::new([HOLE; 256]))[key as usize] = value;
        }
    }
}

/// A result for the console driver to deliver outside its keyboard lock.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// No input, for instance a modifier change.
    None,
    /// Bytes for the tty, before input processing.
    Input(Vec<u8>),
    /// One-based virtual console number.
    Switch(u8),
    /// Direction among allocated consoles.
    Adjacent(i32),
    /// Scroll in half pages.
    Scroll(i32),
    /// Toggle flow control.
    Hold,
    /// Ctrl-Alt-Delete.
    Reboot,
    /// A command typed while Alt and Print are held.
    SysRq(u8),
}

/// Per-console keyboard settings and composition state.
pub struct Keyboard {
    /// K_RAW, K_XLATE, K_MEDIUMRAW, K_UNICODE or K_OFF.
    pub mode: Mode,
    /// High bit or escape prefix.
    pub meta: u32,
    /// Lock state and default lock state.
    pub flags: u8,
    /// Lamps forced by KDSETLED, if any.
    pub lamps: Option<u8>,
    /// Application keypad mode.
    pub keypad: bool,
    /// Application cursor mode.
    pub cursor: bool,
    /// What keys did that the next ones build on.
    pub typing: Typing,
}

/// The part of a character that was typed so far, and the modifiers that hold
/// without a key held down.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Typing {
    /// Modifiers that hold until their key is pressed once more.
    pub locks: u8,
    /// Those that hold for the next key.
    pub sticky: u8,
    /// The next character is an accent.
    pub composes: bool,
    /// The accent that the next character gets.
    pub accent: Option<u32>,
    /// The number of a character, as far as its digits were typed.
    pub number: Option<u32>,
}

impl Default for Keyboard {
    fn default() -> Self {
        Self {
            mode: Mode::Unicode,
            meta: META_ESCAPE,
            flags: 0,
            lamps: None,
            keypad: false,
            cursor: false,
            typing: Typing::default(),
        }
    }
}

impl Keyboard {
    /// Lamps in KDGETLED order.
    pub fn leds(&self) -> u8 {
        self.lamps.unwrap_or(self.flags & 7)
    }

    fn character(&mut self, tables: &Tables, mut ch: u32) -> Action {
        let mut bytes = Vec::new();
        let mut emit = |scalar| {
            if self.mode == Mode::Unicode {
                if let Some(character) = char::from_u32(scalar) {
                    bytes.extend_from_slice(character.encode_utf8(&mut [0; 4]).as_bytes());
                }
            } else {
                bytes.push(scalar as u8)
            }
        };
        if self.typing.composes {
            self.typing.composes = false;
            self.typing.accent = Some(ch);
            return Action::None;
        }
        if let Some(mark) = self.typing.accent.take() {
            if let Some(entry) = tables
                .accents
                .iter()
                .find(|entry| entry[0] == mark && entry[1] == ch)
            {
                ch = entry[2];
            } else if ch == 32 || ch == mark {
                ch = mark
            } else {
                emit(mark)
            }
        }
        emit(ch);
        Action::Input(bytes)
    }

    fn special(&mut self, key: u16, repeat: bool) -> Action {
        match key {
            ENTER => return Action::Input(vec![13]),
            CAPS if !repeat => self.flags ^= 4,
            NUM | BARE_NUM if !repeat => self.flags ^= 2,
            HOLD if !repeat => {
                self.flags ^= 1;
                return Action::Hold;
            }
            SCROLL_FORWARD => return Action::Scroll(1),
            SCROLL_BACK => return Action::Scroll(-1),
            BOOT => return Action::Reboot,
            CAPS_ON => self.flags |= 4,
            COMPOSE => self.typing.composes = true,
            PREVIOUS => return Action::Adjacent(-1),
            NEXT => return Action::Adjacent(1),
            _ => {}
        }
        Action::None
    }

    fn pad(&self, key: u8, tables: &Tables) -> Action {
        if self.keypad {
            if let Some(&ch) = b"pqrstuvwxykmjoMln".get(key as usize) {
                return Action::Input(vec![27, b'O', ch]);
            }
        }
        if self.flags & 2 == 0 {
            let navigation = match key {
                0 => 21,
                1 => 23,
                3 => 25,
                7 => 20,
                9 => 24,
                15 | 16 => 22,
                2 | 4 | 6 | 8 => return self.arrow(key / 2 - 1),
                5 => return Action::Input(b"\x1b[G".to_vec()),
                _ => 255,
            };
            if navigation != 255 {
                return function(tables, navigation);
            }
        }
        b"0123456789+-*/\r,.?()"
            .get(key as usize)
            .map_or(Action::None, |&byte| Action::Input(vec![byte]))
    }

    fn arrow(&self, key: u8) -> Action {
        let prefix = if self.cursor { b'O' } else { b'[' };
        b"BDCA"
            .get(key as usize)
            .map_or(Action::None, |&byte| Action::Input(vec![27, prefix, byte]))
    }

    fn symbol(&mut self, tables: &Tables, symbol: u16, repeat: bool) -> Action {
        let key = symbol as u8;
        match symbol & TYPE {
            LATIN | LETTER => return self.character(tables, key.into()),
            FUNCTION => return function(tables, key),
            SPECIAL => return self.special(symbol, repeat),
            PAD => return self.pad(key, tables),
            DEAD => {
                self.typing.accent = "\x60'^~\",¯˘˙˚˝ˇ˛ͅ゛゜̵̛̣̦̉̓̔̏̑¤µ"
                    .chars()
                    .nth(key as usize)
                    .map(u32::from)
            }
            CONSOLE if key < 63 => return Action::Switch(key + 1),
            CURSOR => return self.arrow(key),
            META if self.meta == META_ESCAPE => return Action::Input(vec![27, key]),
            META => return Action::Input(vec![key | 128]),
            ASCII => {
                let (base, digit) = if key < 10 { (10, key) } else { (16, key - 10) };
                self.typing.number = Some(
                    self.typing
                        .number
                        .unwrap_or(0)
                        .wrapping_mul(base)
                        .wrapping_add(digit.into()),
                );
            }
            LOCK if key < 8 && !repeat => self.typing.locks ^= 1 << key,
            STICKY if key < 8 && !repeat => self.typing.sticky ^= 1 << key,
            DEAD_CHAR => self.typing.accent = Some(key.into()),
            UNICODE_MIN.. => return self.character(tables, (symbol ^ 0xf000).into()),
            _ => {}
        }
        Action::None
    }
}

fn function(tables: &Tables, key: u8) -> Action {
    tables
        .functions
        .get(&key)
        .cloned()
        .map_or(Action::None, Action::Input)
}

/// Physical modifiers follow the keyboard across console switches.
#[derive(Default)]
pub struct Modifiers {
    held: BTreeMap<u8, u8>,
    sysrq: bool,
}

impl Modifiers {
    /// Start with no keys pressed.
    pub const fn new() -> Self {
        Self {
            held: BTreeMap::new(),
            sysrq: false,
        }
    }

    /// The shift-state byte for TIOCLINUX.
    pub fn mask(&self) -> u8 {
        self.held.values().fold(0, |mask, bit| mask | bit)
    }

    /// One evdev event. Values 0, 1 and 2 mean release, press and repeat.
    pub fn event(&mut self, tables: &Tables, kb: &mut Keyboard, code: u8, value: i32) -> Action {
        let plain = tables.get([0, code]);
        let before = self.mask();
        let release = value == 0;
        if release {
            self.held.remove(&code);
        } else if plain & TYPE == SHIFT {
            self.held.insert(code, 1 << ((plain as u8) & 7));
        }
        if code == 99 && (before & ALT_MASK != 0 || self.sysrq) {
            self.sysrq = !release;
            return Action::None;
        }
        if self.sysrq && !release && matches!(plain & TYPE, LATIN | LETTER) {
            return Action::SysRq(plain as u8);
        }
        match kb.mode {
            Mode::Raw => return Action::Input(raw(code, release)),
            Mode::MediumRaw => {
                return Action::Input(if code < 128 {
                    vec![code | if release { 128 } else { 0 }]
                } else {
                    vec![if release { 128 } else { 0 }, 128 | (code >> 7), 128 | code]
                })
            }
            Mode::Off => return Action::None,
            Mode::Translated | Mode::Unicode => {}
        }
        if release {
            if before != self.mask() {
                if let Some(ch) = kb.typing.number.take() {
                    return kb.character(tables, ch);
                }
            }
            return Action::None;
        }
        let table = (before | kb.typing.sticky) ^ kb.typing.locks;
        let mut symbol = tables.get([table, code]);
        if symbol & TYPE == LETTER && kb.flags & 4 != 0 {
            symbol = tables.get([table ^ SHIFT_MASK, code]);
        }
        if symbol & TYPE != STICKY {
            kb.typing.sticky = 0;
        }
        kb.symbol(tables, symbol, value == 2)
    }
}

const EXTENDED: &[(u8, u8)] = &[
    (96, 28),
    (97, 29),
    (98, 53),
    (99, 55),
    (100, 56),
    (102, 71),
    (103, 72),
    (104, 73),
    (105, 75),
    (106, 77),
    (107, 79),
    (108, 80),
    (109, 81),
    (110, 82),
    (111, 83),
    (125, 91),
    (126, 92),
    (127, 93),
];

/// Translate an E0-prefixed set 1 make code to an input key number.
pub fn extended(scan: u8) -> Option<u8> {
    EXTENDED
        .iter()
        .find(|pair| pair.1 == scan)
        .map(|pair| pair.0)
}

fn raw(code: u8, release: bool) -> Vec<u8> {
    let up = if release { 128 } else { 0 };
    match code {
        119 => vec![0xe1, 29 | up, 69 | up],
        99 if release => vec![0xe0, 0xb7, 0xe0, 0xaa],
        99 => vec![0xe0, 42, 0xe0, 55],
        1..=83 | 86..=88 => vec![code | up],
        _ => EXTENDED
            .iter()
            .find(|pair| pair.0 == code)
            .map_or_else(Vec::new, |pair| vec![0xe0, pair.1 | up]),
    }
}
