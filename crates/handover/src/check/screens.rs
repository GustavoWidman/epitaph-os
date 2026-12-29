//! Whether each virtual console that is a terminal has a screen, with as much
//! text as fits there, and whether those who control one are there.

use core::str;

use super::{each, exists, find, rising, Checked, NO_FILE, NO_PROCESS, NO_TERMINAL};
use crate::{
    parts::{
        ConsoleControl, ConsoleMode, Consoles, Life, Screen, ScreenCursor, ScreenPage, ScreenText,
        Sequence, Terminal, TextStyle, To, Within,
    },
    section::Section,
    Error, Record, Why,
};

const COLUMNS: &str = "another number of columns";

pub fn check(record: &Record) -> Result<(), Error> {
    rising(&record.screens, |own| own.terminal)?;
    each(&record.terminals, |terminal| {
        let has = find(&record.screens, |own| own.terminal, terminal.number).is_some();
        match terminal.console().is_some() == has {
            true => Ok(()),
            false if has => Err("a line with a screen"),
            false => Err("a virtual console without its screen"),
        }
    })?;
    each(&record.screens, |own| {
        exists(&record.terminals, |at| at.number, own.terminal, NO_TERMINAL)?;
        check_screen(own)
    })?;
    check_consoles_once(record).map_err(|why| Why::Value(why).of(Terminal::NAME))?;
    check_texts(record)?;
    each(record.console_control.as_slice(), |all| {
        check_control(record, all)
    })
}

/// There are few consoles, and no more of them with a screen each.
fn check_consoles_once(record: &Record) -> Checked {
    let mut seen = 0u64;
    for number in record.terminals.iter().filter_map(Terminal::console) {
        let own = 1 << number;
        if seen & own != 0 {
            return Err("a virtual console that is there twice");
        }
        seen |= own;
    }
    Ok(())
}

fn check_screen(own: &Screen) -> Checked {
    let side = 1..=Screen::SIDE;
    if !side.contains(&own.columns)
        || !side.contains(&own.rows)
        || u64::from(own.columns) * u64::from(own.rows) > Screen::CELLS
    {
        return Err("a screen of another size");
    }
    check_page(own, &own.page)?;
    own.hidden
        .iter()
        .try_for_each(|page| check_page(own, page))?;
    let stops = &own.tabs;
    if !stops.is_sorted_by(|one, next| one < next)
        || stops.last().is_some_and(|&at| u32::from(at) >= own.columns)
    {
        return Err("tab stops out of order");
    }
    check_style(&own.usual)?;
    if own.dim > 15 || own.underline.is_some_and(|color| color > 15) {
        return Err("no such color");
    }
    check_sequence(&own.sequence)
}

fn check_page(own: &Screen, page: &ScreenPage) -> Checked {
    let [first, end] = page.region;
    if first >= end || end > own.rows {
        return Err("rows that cannot scroll");
    }
    let is_inside = |at: &ScreenCursor| at.column < own.columns && at.row < own.rows;
    if !is_inside(&page.cursor) || !is_inside(&page.saved) {
        return Err("a cursor outside the screen");
    }
    check_style(&page.cursor.style)?;
    check_style(&page.saved.style)
}

fn check_style(style: &TextStyle) -> Checked {
    let is_color = |color| color < 256 || color & !(TextStyle::RGB - 1) == TextStyle::RGB;
    match is_color(style.foreground) && is_color(style.background) {
        true => Ok(()),
        false => Err("no such color"),
    }
}

fn check_sequence(own: &Sequence) -> Checked {
    let places = match own.within {
        Within::Color => Sequence::DIGITS,
        _ => own.numbers.len() as u8,
    };
    let is_read = |digits: u8| own.color >> (4 * digits) == 0;
    if own.place >= places || own.within == Within::Color && !is_read(own.place) {
        return Err("a control sequence with more numbers than it can have");
    }
    if !(10..=12).contains(&own.mapping) {
        return Err("no such characters");
    }
    let character = &own.character.0;
    let is_started = str::from_utf8(character)
        .is_err_and(|why| why.valid_up_to() == 0 && why.error_len().is_none());
    match character.is_empty() || is_started {
        true => Ok(()),
        false => Err("no part of a character"),
    }
}

fn check_texts(record: &Record) -> Result<(), Error> {
    let texts = &record.screen_texts;
    let of = |text: &ScreenText| (text.terminal, text.is_hidden);
    if !texts.is_sorted_by_key(of) {
        return Err(Why::Value("texts out of order").of(ScreenText::NAME));
    }
    each(texts, |text| {
        let screen = find(&record.screens, |own| own.terminal, text.terminal);
        let screen = screen.ok_or("no such screen")?;
        if text.is_hidden && screen.hidden.is_none() {
            return Err("text of a page that is not there");
        }
        check_text(screen, text)
    })?;
    each(&record.screens, |own| {
        // Only the page that programs write to at first has a history.
        let history = |has| if has { Screen::HISTORY } else { 0 };
        let has_history = own.hidden.is_none();
        check_lines(record, own, &own.page, false, history(has_history))?;
        match &own.hidden {
            Some(page) => check_lines(record, own, page, true, history(true)),
            None => Ok(()),
        }
    })
}

/// Whether as many lines of one page are there as it can have, or none if
/// nobody wrote there.
fn check_lines(
    record: &Record,
    own: &Screen,
    page: &ScreenPage,
    is_hidden: bool,
    history: usize,
) -> Checked {
    let lines = record.text_of(own.terminal, is_hidden).iter();
    let lines: usize = lines.map(|text| text.lines.len()).sum();
    let rows = own.rows as usize;
    let above = lines.saturating_sub(rows);
    if lines != 0 && lines < rows || above > history {
        return Err("another number of lines");
    }
    match page.scrolled as usize <= above {
        true => Ok(()),
        false => Err("a page that shows lines that it does not have"),
    }
}

fn check_text(screen: &Screen, text: &ScreenText) -> Checked {
    if text.lines.is_empty() {
        return Err("text without a line");
    }
    if text.lines.iter().any(|&len| len > screen.columns) {
        return Err(COLUMNS);
    }
    let cells: u64 = text.lines.iter().map(|&len| u64::from(len)).sum();
    let mut styled = 0;
    for run in &text.runs {
        if run.cells == 0 {
            return Err("a run without a cell");
        }
        check_style(&run.style)?;
        styled += u64::from(run.cells);
    }
    let characters = str::from_utf8(&text.text.0).map_err(|_| "text that is no UTF-8")?;
    match styled == cells && characters.chars().count() as u64 == cells {
        true => Ok(()),
        false => Err("another number of characters than it has cells"),
    }
}

fn check_control(record: &Record, all: &ConsoleControl) -> Checked {
    let modes = &all.modes;
    if !modes.is_sorted_by(|one, next| one.number < next.number) {
        return Err("consoles out of order");
    }
    modes.iter().try_for_each(|own| check_mode(record, own))?;
    if !all.hearers.is_sorted_by(|one, next| one < next) {
        return Err("files out of order");
    }
    all.hearers.iter().try_for_each(|&number| {
        let file = find(&record.files, |file| file.number, number).ok_or(NO_FILE)?;
        match file.to {
            To::Written(_) => Ok(()),
            _ => Err("a file that tells of nothing"),
        }
    })
}

fn check_mode(record: &Record, own: &ConsoleMode) -> Checked {
    let is_one = |number| (1..=Consoles::LAST).contains(&number);
    let pending = own.controller.as_ref().and_then(|by| by.pending);
    if !is_one(own.number) || !pending.is_none_or(is_one) {
        return Err("no such console");
    }
    let Some(by) = &own.controller else {
        return Ok(());
    };
    let process = find(&record.processes, |process| process.pid, by.pid).ok_or(NO_PROCESS)?;
    match process.life {
        Life::Ended(_) => Err("a console that nobody can release"),
        _ => Ok(()),
    }
}
