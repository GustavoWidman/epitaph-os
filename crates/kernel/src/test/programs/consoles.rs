//! The virtual consoles as the next kernel gets them.

use alloc::{boxed::Box, vec, vec::Vec};

use abi::{Errno, OpenFlags};
use handover::{
    parts::{ConsoleFont, Consoles, KeyTable, KeyText, Keymap, VirtualConsole},
    Bytes, Record,
};

use super::machine;
use crate::{
    display,
    kexec::memory::scarce,
    terminal::vt::{self, record},
    test::{check, TestResult},
};

/// Consoles that nothing else here uses.
const NUMBERS: [u32; 2] = [40, 41];

/// The next kernel has them as they were, whether or not somebody uses them there.
pub fn consoles_come_back() -> TestResult {
    let before = recorded()?;
    let left = left();
    record::expect(&left);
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
    record::expect(&before);
    Ok(())
}

/// Without memory for all of the record there is none, and the consoles stay.
pub fn no_memory_leaves_consoles_alone() -> TestResult {
    let before = recorded()?;
    record::expect(&left());
    let wanted = recorded()?;
    for granted in 0.. {
        scarce::after(granted);
        let mut record = machine();
        let result = record::leave(&mut record);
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
    record::expect(&before);
    Ok(())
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
