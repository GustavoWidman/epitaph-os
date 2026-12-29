//! The virtual consoles as the next kernel gets them.

use alloc::{boxed::Box, vec, vec::Vec};
use core::iter;

use abi::{Errno, OpenFlags};
use handover::{
    parts::{
        self, ConsoleControl, ConsoleFont, ConsoleMode, Consoles, KeyTable, KeyText, Keymap,
        Terminal, Typed, Typing, VirtualConsole,
    },
    Bytes, Record,
};

use super::{machine, PAGE};
use crate::{
    display,
    kexec::{memory::scarce, programs::pages_to_make},
    mm,
    terminal::vt::{self, record},
    test::{check, TestResult},
};

/// Consoles that nothing else here uses.
const NUMBERS: [u32; 2] = [40, 41];

/// The next kernel has them as they were, whether or not somebody uses them there.
pub fn consoles_come_back() -> TestResult {
    let before = recorded()?;
    let left = left();
    expect(&left)?;
    let again = recorded()?;
    check(again.consoles == left.consoles, "another keyboard")?;
    check(own(&again) == own(&left), "consoles that nobody has used")?;
    for number in NUMBERS {
        let file = vt::open(number, OpenFlags::O_NOCTTY);
        file.map_err(|_| "a console does not open")?;
    }
    let mut left = own(&left);
    if display::get().is_none() {
        left.iter_mut().for_each(|own| own.font = None);
    }
    let again = recorded()?;
    check(own(&again) == left, "consoles that somebody has used")?;
    // Those that nobody has changed take no room.
    let is_one = |own: &VirtualConsole| own.number == 1;
    check(
        !again.virtual_consoles.iter().any(is_one),
        "a console that is as it was made",
    )?;
    expect(&before)
}

/// Consoles that nothing else here uses, with something on their screens.
const SHOWN: [u32; 2] = [42, 43];

/// A key that is down as the last kernel leaves, and what a program reads that
/// takes the numbers of keys once it comes up.
const KEY: u8 = 30;
const IS_UP: u8 = KEY | 0x80;

/// The next kernel shows what this one did, and has the keys come up that were
/// down. That takes no more memory than was counted for it.
pub fn screens_come_back() -> TestResult {
    let before = recorded()?;
    let left = shown(&before)?;
    let free = || mm::settled_stats().free_bytes / PAGE;
    let had = free();
    expect(&left)?;
    let mut consoles = Vec::new();
    for (number, own) in SHOWN.into_iter().zip(&left.terminals) {
        let terminal = vt::get(number).map_err(|_| "no console")?;
        terminal.go_on_as(own)?;
        consoles.push(terminal);
    }
    record::go_on(&left);
    let took = had.saturating_sub(free());
    let mut without = machine();
    without.consoles = left.consoles.clone();
    check(
        took <= pages_to_make(&left) - pages_to_make(&without),
        "they take more than the last kernel thought",
    )?;
    let mut again = machine();
    for (terminal, own) in consoles.iter().zip(&left.terminals) {
        let recorded = terminal.recorded(own.number);
        again.terminals.push(recorded.map_err(|_| "a terminal")?);
        let recorded = record::leave_screen(terminal, own.number, &mut again);
        recorded.map_err(|_| "a screen that cannot be left")?;
    }
    let typed = &mut again.terminals[0].input;
    let is_up = matches!(typed, Typed::Lines(own) if own.editing.0 == [IS_UP]);
    check(is_up, "a key that stays down")?;
    *typed = left.terminals[0].input.clone();
    check(again.terminals == left.terminals, "other terminals")?;
    check(again.screens == left.screens, "other screens")?;
    check(again.screen_texts == left.screen_texts, "another text")?;
    let control = record::leave_control(iter::empty(), &mut again);
    control.map_err(|_| "a mode that cannot be left")?;
    let modes = |record: &Record| Some(record.console_control.as_ref()?.modes.clone());
    check(modes(&again) == modes(&left), "a mode")?;
    expect(&before)
}

/// Without memory for all of the record there is none, and the consoles stay.
pub fn no_memory_leaves_consoles_alone() -> TestResult {
    let before = recorded()?;
    expect(&left())?;
    let wanted = recorded()?;
    let console = vt::get(1).map_err(|_| "no console")?;
    for granted in 0.. {
        scarce::after(granted);
        let mut record = machine();
        let result = record::leave(&mut record)
            .and_then(|()| record::leave_screen(&console, 1, &mut record))
            .and_then(|()| record::leave_control(iter::empty(), &mut record));
        scarce::after(usize::MAX);
        match result {
            Err(Errno::ENOMEM) => {}
            Err(_) => return Err("another error than ENOMEM"),
            Ok(()) => {
                check(granted > 5, "it asks for no memory")?;
                break;
            }
        }
    }
    check(recorded()? == wanted, "other consoles than before")?;
    expect(&before)
}

fn expect(record: &Record) -> TestResult {
    record::expect(record).map_err(|_| "consoles that are not taken")
}

/// A console with a text on both pages and one with little, which has somebody
/// type an accent.
fn shown(before: &Record) -> Result<Box<Record>, &'static str> {
    let any = vt::get(1).map_err(|_| "no console")?;
    let mut any = any.recorded(1).map_err(|_| "a terminal")?;
    // `c_lflag` with `ICANON`, so that it does not show what is typed.
    any.settings[12..16].copy_from_slice(&2u32.to_ne_bytes());
    let mut record = machine();
    let consoles = before.consoles.clone().ok_or("no consoles")?;
    record.consoles = Some(Consoles {
        front: SHOWN[0],
        ..consoles
    });
    let own = left().virtual_consoles.swap_remove(0);
    record.virtual_consoles.push(VirtualConsole {
        number: SHOWN[0],
        // `K_MEDIUMRAW`.
        mode: 2,
        ..own
    });
    for (at, console) in SHOWN.into_iter().enumerate() {
        let number = at as u32 + 1;
        record.terminals.push(Terminal {
            number,
            device: Terminal::of_console(console),
            window: [5, 20, 0, 0],
            ..any.clone()
        });
        let mut cells = screen::Terminal::new(20, 5, vt::HISTORY);
        if at == 0 {
            for _ in 0..400 {
                cells.write(b"\x1b[31mred \x1b[1;44mbold\x1b[m \xc3\xa4\r\n");
            }
            cells.write(b"\x1b[?1049h\x1b[2;4r\x1b[4;38;2;1;2;3mpage\x1b[3");
        } else {
            cells.write(b"$ ");
        }
        let mut copy = screen::Copy::default();
        let own = loop {
            match cells.recorded(&mut copy) {
                Some(own) => break own,
                None => copy.make_room(20).map_err(|_| "no room for a copy")?,
            }
        };
        let mut own = parts::Screen {
            terminal: number,
            typing: Typing {
                accent: (at == 1).then_some(0x5e),
                ..own.typing
            },
            ..own
        };
        let is_put = copy.put_into(&mut own, &mut record.screen_texts);
        is_put.map_err(|_| "no room for a text")?;
        record.screens.push(own);
    }
    record.console_control = Some(ConsoleControl {
        is_blank: false,
        held: vec![KEY],
        modes: vec![ConsoleMode {
            number: SHOWN[0],
            wait: 1,
            release: 10,
            acquire: 12,
            controller: None,
        }],
        hearers: Vec::new(),
    });
    Ok(record)
}

fn recorded() -> Result<Box<Record>, &'static str> {
    let mut record = machine();
    record::leave(&mut record).map_err(|_| "consoles cannot be left")?;
    Ok(record)
}

fn own(record: &Record) -> Vec<VirtualConsole> {
    let all = record.virtual_consoles.iter();
    all.filter(|own| NUMBERS.contains(&own.number))
        .cloned()
        .collect()
}

fn left() -> Box<Record> {
    let mut record = machine();
    record.consoles = Some(Consoles {
        front: vt::active(),
        shows_log: 0,
        is_locked: true,
        repeat: [400, 50],
        keys: Some(Keymap {
            tables: vec![KeyTable {
                modifiers: 2,
                symbols: (0..256).collect(),
            }],
            texts: vec![KeyText {
                number: 7,
                text: Bytes(b"text".to_vec()),
            }],
            accents: vec![[1, 2, 3]],
        }),
    });
    let console = VirtualConsole {
        number: NUMBERS[0],
        mode: 1,
        meta: 3,
        locks: 0x22,
        lamps: Some(5),
        palette: core::array::from_fn(|at| at as u8),
        font: None,
    };
    let font = ConsoleFont {
        width: 9,
        height: 2,
        glyphs: Bytes((0..4).cycle().take(256 * 4).collect()),
        characters: vec![[0x41, 0], [0x42, 255]],
    };
    let other = VirtualConsole {
        number: NUMBERS[1],
        lamps: None,
        font: Some(font),
        ..console.clone()
    };
    record.virtual_consoles = vec![console, other];
    record
}
