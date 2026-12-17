//! Linux console requests, shared by the permission check and the handlers.

/// Play a continuous tone.
pub(super) const KIOCSOUND: u32 = 0x4b2f;
/// Play a timed tone.
pub(super) const KDMKTONE: u32 = 0x4b30;
/// Read the lamp mask.
pub(super) const KDGETLED: u32 = 0x4b31;
/// Override the lamp mask.
pub(super) const KDSETLED: u32 = 0x4b32;
/// Read the keyboard type.
pub(super) const KDGKBTYPE: u32 = 0x4b33;
/// Select text or graphics mode.
pub(super) const KDSETMODE: u32 = 0x4b3a;
/// Read the display mode.
pub(super) const KDGETMODE: u32 = 0x4b3b;
/// Read the keyboard encoding.
pub(super) const KDGKBMODE: u32 = 0x4b44;
/// Select the keyboard encoding.
pub(super) const KDSKBMODE: u32 = 0x4b45;
/// Read a key table entry.
pub(super) const KDGKBENT: u32 = 0x4b46;
/// Write a key table entry.
pub(super) const KDSKBENT: u32 = 0x4b47;
/// Read a function string.
pub(super) const KDGKBSENT: u32 = 0x4b48;
/// Write a function string.
pub(super) const KDSKBSENT: u32 = 0x4b49;
/// Read the byte accent table.
pub(super) const KDGKBDIACR: u32 = 0x4b4a;
/// Replace the byte accent table.
pub(super) const KDSKBDIACR: u32 = 0x4b4b;
/// Set repeat delay and period in milliseconds.
pub(super) const KDKBDREP: u32 = 0x4b52;
/// Read Meta handling.
pub(super) const KDGKBMETA: u32 = 0x4b62;
/// Select Meta handling.
pub(super) const KDSKBMETA: u32 = 0x4b63;
/// Read keyboard lock bits.
pub(super) const KDGKBLED: u32 = 0x4b64;
/// Set keyboard lock bits.
pub(super) const KDSKBLED: u32 = 0x4b65;
/// Read Unicode to glyph mappings.
pub(super) const GIO_UNIMAP: u32 = 0x4b66;
/// Install Unicode to glyph mappings.
pub(super) const PIO_UNIMAP: u32 = 0x4b67;
/// Clear Unicode to glyph mappings.
pub(super) const PIO_UNIMAPCLR: u32 = 0x4b68;
/// Restore the built-in font.
pub(super) const PIO_FONTRESET: u32 = 0x4b6d;
/// Read the RGB palette.
pub(super) const GIO_CMAP: u32 = 0x4b70;
/// Replace the RGB palette.
pub(super) const PIO_CMAP: u32 = 0x4b71;
/// Operate on the console font.
pub(super) const KDFONTOP: u32 = 0x4b72;
/// Read the Unicode accent table.
pub(super) const KDGKBDIACRUC: u32 = 0x4bfa;
/// Replace the Unicode accent table.
pub(super) const KDSKBDIACRUC: u32 = 0x4bfb;
/// Dispatch a Linux console subcommand.
pub(super) const TIOCLINUX: u32 = 0x541c;
/// Find a free terminal number.
pub(super) const VT_OPENQRY: u32 = 0x5600;
/// Read the switching policy.
pub(super) const VT_GETMODE: u32 = 0x5601;
/// Set the switching policy.
pub(super) const VT_SETMODE: u32 = 0x5602;
/// Read the active terminal and open mask.
pub(super) const VT_GETSTATE: u32 = 0x5603;
/// Answer a release or acquisition signal.
pub(super) const VT_RELDISP: u32 = 0x5605;
/// Request a foreground terminal.
pub(super) const VT_ACTIVATE: u32 = 0x5606;
/// Wait for a foreground terminal.
pub(super) const VT_WAITACTIVE: u32 = 0x5607;
/// Discard an unused terminal.
pub(super) const VT_DISALLOCATE: u32 = 0x5608;
/// Resize in rows and columns.
pub(super) const VT_RESIZE: u32 = 0x5609;
/// Resize by cell or pixel dimensions.
pub(super) const VT_RESIZEX: u32 = 0x560a;
/// Inhibit switching.
pub(super) const VT_LOCKSWITCH: u32 = 0x560b;
/// Allow switching.
pub(super) const VT_UNLOCKSWITCH: u32 = 0x560c;
/// Read the high glyph bit mask.
pub(super) const VT_GETHIFONTMASK: u32 = 0x560d;
/// Wait for console events.
pub(super) const VT_WAITEVENT: u32 = 0x560e;
/// Set the policy and activate a terminal.
pub(super) const VT_SETACTIVATE: u32 = 0x560f;
/// Read grid size and cursor position in cells.
pub(super) const VT_GETCONSIZECSRPOS: u32 = 0x80085610;

/// Load glyphs with 32 scanlines of storage.
pub(super) const KD_FONT_OP_SET: u32 = 0;
/// Read glyphs with 32 scanlines of storage.
pub(super) const KD_FONT_OP_GET: u32 = 1;
/// Restore the default font.
pub(super) const KD_FONT_OP_SET_DEFAULT: u32 = 2;
/// Load glyphs with the specified scanline count.
pub(super) const KD_FONT_OP_SET_TALL: u32 = 4;
/// Read glyphs with the actual scanline count.
pub(super) const KD_FONT_OP_GET_TALL: u32 = 5;

/// Unblank the screen.
pub(super) const TIOCL_UNBLANKSCREEN: u8 = 4;
/// Read the modifier mask.
pub(super) const TIOCL_GETSHIFTSTATE: u8 = 6;
/// Read mouse reporting mode.
pub(super) const TIOCL_GETMOUSEREPORTING: u8 = 7;
/// Select VESA blanking mode.
pub(super) const TIOCL_SETVESABLANK: u8 = 10;
/// Choose the destination of kernel messages.
pub(super) const TIOCL_SETKMSGREDIRECT: u8 = 11;
/// Read the zero-based foreground index.
pub(super) const TIOCL_GETFGCONSOLE: u8 = 12;
/// Scroll by a signed row count.
pub(super) const TIOCL_SCROLLCONSOLE: u8 = 13;
/// Blank the screen.
pub(super) const TIOCL_BLANKSCREEN: u8 = 14;
/// Read the blanked terminal number.
pub(super) const TIOCL_BLANKEDSCREEN: u8 = 15;
/// Read the destination of kernel messages.
pub(super) const TIOCL_GETKMSGREDIRECT: u8 = 17;
/// Read bracketed paste mode.
pub(super) const TIOCL_GETBRACKETEDPASTE: u8 = 18;

/// Foreground terminal changed.
pub(super) const VT_EVENT_SWITCH: u32 = 1;
/// Screen blanked event bit.
pub(super) const VT_EVENT_BLANK: u32 = 2;
/// Screen unblanked event bit.
pub(super) const VT_EVENT_UNBLANK: u32 = 4;
/// Terminal dimensions changed.
pub(super) const VT_EVENT_RESIZE: u32 = 8;
