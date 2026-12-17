//! Linux keyboard symbols. The high byte identifies the handler and the low
//! byte selects a value within it. Other symbols encode Unicode with XOR 0xf000.
/// Mask of the symbol type in a table entry.
pub(super) const TYPE: u16 = 0xff00;
/// An eight-bit character.
pub(super) const LATIN: u16 = 0x000;
/// Index in the function string table.
pub(super) const FUNCTION: u16 = 0x100;
/// An action of the console itself.
pub(super) const SPECIAL: u16 = 0x200;
/// A numeric keypad key.
pub(super) const PAD: u16 = 0x300;
/// Index in the list of combining accents.
pub(super) const DEAD: u16 = 0x400;
/// Zero-based destination console.
pub(super) const CONSOLE: u16 = 0x500;
/// A cursor key.
pub(super) const CURSOR: u16 = 0x600;
/// Index of a held modifier in the shift-state byte.
pub(super) const SHIFT: u16 = 0x700;
/// A character with Meta applied.
pub(super) const META: u16 = 0x800;
/// A digit in a decimal or hexadecimal character code.
pub(super) const ASCII: u16 = 0x900;
/// A modifier toggled on each press.
pub(super) const LOCK: u16 = 0xa00;
/// A character affected by Caps Lock.
pub(super) const LETTER: u16 = 0xb00;
/// A modifier held for the next key.
pub(super) const STICKY: u16 = 0xc00;
/// An accent supplied as a character code.
pub(super) const DEAD_CHAR: u16 = 0xd00;
/// First high byte outside the reserved symbol types.
pub(super) const UNICODE_MIN: u16 = 0x1000;

/// Unassigned table entry.
pub(super) const HOLE: u16 = SPECIAL;
/// Send a carriage return.
pub(super) const ENTER: u16 = SPECIAL | 1;
/// Toggle Caps Lock.
pub(super) const CAPS: u16 = SPECIAL | 7;
/// Toggle Num Lock.
pub(super) const NUM: u16 = SPECIAL | 8;
/// Stop or resume terminal output.
pub(super) const HOLD: u16 = SPECIAL | 9;
/// Scroll towards live output.
pub(super) const SCROLL_FORWARD: u16 = SPECIAL | 10;
/// Scroll towards older rows.
pub(super) const SCROLL_BACK: u16 = SPECIAL | 11;
/// Request Ctrl-Alt-Delete handling.
pub(super) const BOOT: u16 = SPECIAL | 12;
/// Enable Caps Lock.
pub(super) const CAPS_ON: u16 = SPECIAL | 13;
/// Compose the next two characters.
pub(super) const COMPOSE: u16 = SPECIAL | 14;
/// Switch to the preceding allocated terminal.
pub(super) const PREVIOUS: u16 = SPECIAL | 16;
/// Switch to the following allocated terminal.
pub(super) const NEXT: u16 = SPECIAL | 17;
/// Num Lock independent of application keypad mode.
pub(super) const BARE_NUM: u16 = SPECIAL | 19;
/// Absent map marker at key zero.
pub(super) const NO_MAP: u16 = SPECIAL | 127;

/// Either Shift key.
pub(super) const SHIFT_KEY: u16 = SHIFT;
/// Right Alt selects the alternate graphic table.
pub(super) const ALT_GR: u16 = SHIFT | 1;
/// Either Control key.
pub(super) const CONTROL: u16 = SHIFT | 2;
/// Left Alt selects Meta bindings.
pub(super) const ALT: u16 = SHIFT | 3;
/// Shift bit in the table index.
pub(super) const SHIFT_MASK: u8 = 1 << (SHIFT_KEY as u8);
/// Control bit in the table index.
pub(super) const CONTROL_MASK: u8 = 1 << (CONTROL as u8);
/// Alt bit in the table index.
pub(super) const ALT_MASK: u8 = 1 << (ALT as u8);
