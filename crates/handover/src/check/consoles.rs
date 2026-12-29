//! Whether the virtual consoles are ones that a kernel can have.

use super::{each, Checked};
use crate::{
    parts::{ConsoleFont, Consoles, KeyTable, Keymap, VirtualConsole},
    section::Section,
    Error, Record, Why,
};

pub fn check(record: &Record) -> Result<(), Error> {
    each(record.consoles.as_slice(), check_consoles)?;
    let own = &record.virtual_consoles;
    each(own, check_console)?;
    let is_right = match own.is_sorted_by(|one, next| one.number < next.number) {
        false => Err("consoles out of order"),
        true if record.consoles.is_none() && !own.is_empty() => Err("none is in front"),
        true => Ok(()),
    };
    is_right.map_err(|why| Why::Value(why).of(VirtualConsole::NAME))
}

fn check_consoles(all: &Consoles) -> Checked {
    if !(1..=Consoles::LAST).contains(&all.front) || all.shows_log > Consoles::LAST {
        return Err("no such console");
    }
    if all.repeat.contains(&0) {
        return Err("a key that repeats at once");
    }
    all.keys.as_ref().map_or(Ok(()), check_keys)
}

fn check_keys(keys: &Keymap) -> Checked {
    let tables = &keys.tables;
    if !tables.is_sorted_by(|one, next| one.modifiers < next.modifiers)
        || !keys
            .texts
            .is_sorted_by(|one, next| one.number < next.number)
    {
        return Err("keys out of order");
    }
    let is_whole = |table: &KeyTable| table.symbols.len() == KeyTable::KEYS;
    if !tables.iter().all(is_whole) || keys.accents.len() >= Keymap::ACCENTS {
        return Err("another number of keys");
    }
    Ok(())
}

fn check_console(own: &VirtualConsole) -> Checked {
    if !(1..=Consoles::LAST).contains(&own.number) {
        return Err("no such console");
    }
    if own.mode > VirtualConsole::LAST_MODE || !VirtualConsole::META.contains(&own.meta) {
        return Err("no mode of a keyboard");
    }
    let lamps = own.lamps.unwrap_or(0);
    if own.locks & !VirtualConsole::LOCKS != 0 || lamps & !VirtualConsole::LAMPS != 0 {
        return Err("a lamp that no keyboard has");
    }
    own.font.as_ref().map_or(Ok(()), check_font)
}

fn check_font(font: &ConsoleFont) -> Checked {
    let size = 1..=ConsoleFont::MOST;
    if !size.contains(&font.width) || !size.contains(&font.height) {
        return Err("a font of another size");
    }
    let glyphs = &font.glyphs.0;
    if glyphs.is_empty() || !glyphs.len().is_multiple_of(font.glyph_len()) {
        return Err("a part of a character");
    }
    match font.characters.is_sorted_by(|one, next| one[0] < next[0]) {
        true => Ok(()),
        false => Err("characters out of order"),
    }
}
