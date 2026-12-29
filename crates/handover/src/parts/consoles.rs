//! The virtual consoles, whether or not somebody uses them.

use alloc::vec::Vec;

use crate::wire::{fields, Bytes};

fields! {
    /// What holds for all virtual consoles and for the keyboard.
    pub struct Consoles {
        /// The number of the one in front.
        pub front: u32,
        /// Which one shows what the kernel logs, or 0 for the one in front.
        pub shows_log: u32,
        /// Nobody can bring another one to the front.
        pub is_locked: bool,
        /// After how many milliseconds a key that is held repeats, and how many
        /// there are from one time to the next.
        pub repeat: [u32; 2],
        /// None if nobody has changed what the keys do.
        pub keys: Option<Keymap>,
    }

    /// What the keys do.
    pub struct Keymap {
        /// In the order of their modifiers.
        pub tables: Vec<KeyTable>,
        /// The texts of keys, in the order of their numbers.
        pub texts: Vec<KeyText>,
        /// An accent, a letter and what both make, as code points of Unicode.
        pub accents: Vec<[u32; 3]>,
    }

    /// What each key does with these modifiers held.
    pub struct KeyTable {
        /// The bits of the modifiers.
        pub modifiers: u8,
        /// The symbol of each of the [`KeyTable::KEYS`], as `KDSKBENT` takes it.
        pub symbols: Vec<u16>,
    }

    pub struct KeyText {
        pub number: u8,
        pub text: Bytes,
    }

    /// A virtual console of which programs changed something.
    pub struct VirtualConsole {
        pub number: u32,
        /// What programs read of its keys, as `KDSKBMODE` takes it.
        pub mode: u32,
        /// What a key with Meta sends, as `KDSKBMETA` takes it.
        pub meta: u32,
        /// The locks of Scroll, Num and Caps, and in the upper half those that it
        /// begins with.
        pub locks: u8,
        /// The lamps that `KDSETLED` set, whatever is locked.
        pub lamps: Option<u8>,
        /// The red, green and blue of each of 16 colors.
        pub palette: [u8; 48],
        /// None if it has the font of the kernel.
        pub font: Option<ConsoleFont>,
    }

    pub struct ConsoleFont {
        /// The pixels of a character, up to [`ConsoleFont::MOST`] each.
        pub width: u32,
        pub height: u32,
        /// The rows of one character after the other, of whole bytes each.
        pub glyphs: Bytes,
        /// Characters, in rising order, each with the number of its glyph.
        pub characters: Vec<[u16; 2]>,
    }
}

impl Consoles {
    /// The highest number of a virtual console. The first one is 1.
    pub const LAST: u32 = 63;
}

impl Keymap {
    /// Fewer accents than this has a map.
    pub const ACCENTS: usize = 256;

    /// How many bytes it takes besides itself.
    pub(crate) fn bytes(&self) -> usize {
        let texts = self.texts.iter().map(|own| own.text.0.len());
        self.tables.len() * KeyTable::KEYS * size_of::<u16>()
            + texts.sum::<usize>()
            + size_of_val(&self.accents[..])
    }
}

impl KeyTable {
    pub const KEYS: usize = 256;
}

impl VirtualConsole {
    /// The highest mode, and what there is for Meta.
    pub const LAST_MODE: u32 = 4;
    pub const META: [u32; 2] = [3, 4];
    /// The bits of `locks`, and of `lamps`.
    pub const LOCKS: u8 = 0x77;
    pub const LAMPS: u8 = 7;

    /// How many bytes it takes besides itself.
    pub(crate) fn bytes(&self) -> usize {
        self.font.as_ref().map_or(0, |font| {
            font.glyphs.0.len() + size_of_val(&font.characters[..])
        })
    }
}

impl ConsoleFont {
    pub const MOST: u32 = 32;

    /// The bytes of a glyph.
    pub fn glyph_len(&self) -> usize {
        self.width.div_ceil(8) as usize * self.height as usize
    }
}
