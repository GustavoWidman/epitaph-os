//! The virtual consoles as the next kernel gets them: what programs changed of
//! them and of the keyboard. What is on their screens stays behind, and no
//! program that goes on has one open.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use handover::{
    parts::{ConsoleFont, Consoles, VirtualConsole},
    Bytes, Record,
};
use keymap::Mode;
use vfs::Result;

use super::{font::Face, keyboard, switch::LOCKED, Screen, ACTIVE, LAST, REDIRECT, TERMINALS};
use crate::{
    display,
    kexec::memory::{list_of, push},
    sync::Mutex,
};

/// Those of the last kernel that nobody has used under this one.
static LEFT: Mutex<Vec<VirtualConsole>> = Mutex::new(Vec::new());

/// Adds the consoles to `record`.
pub(crate) fn leave(record: &mut Record) -> Result<()> {
    record.consoles = Some(Consoles {
        front: super::active(),
        shows_log: REDIRECT.load(Ordering::Acquire),
        is_locked: LOCKED.load(Ordering::Acquire),
        repeat: keyboard::repeat(),
        keys: keyboard::recorded()?,
    });
    let left = LEFT.lock();
    let mut usual = usual();
    for number in 1..=LAST {
        let terminal = TERMINALS.lock().get(number as usize).cloned().flatten();
        let own = match terminal {
            Some(terminal) => {
                let state = terminal.state.lock();
                let Some(screen) = &state.screen else {
                    continue;
                };
                let (own, face) = (screen.recorded(number), screen.face.clone());
                drop(state);
                with_font(own, &face)?
            }
            None => match left.iter().find(|own| own.number == number) {
                Some(own) => copy(own)?,
                None => continue,
            },
        };
        usual.number = number;
        if own != usual {
            push(&mut record.virtual_consoles, own)?;
        }
    }
    Ok(())
}

/// Has the consoles be as `record` says, each once somebody uses it. That is
/// before any driver has found a keyboard or a screen shows a console.
pub(crate) fn expect(record: &Record) {
    let Some(all) = &record.consoles else {
        return;
    };
    ACTIVE.store(all.front, Ordering::Release);
    REDIRECT.store(all.shows_log, Ordering::Release);
    LOCKED.store(all.is_locked, Ordering::Release);
    keyboard::go_on(all.repeat, all.keys.as_ref());
    *LEFT.lock() = record.virtual_consoles.clone();
}

/// What the last kernel left of console `number`, once.
pub(super) fn take(number: u32) -> Option<VirtualConsole> {
    let mut left = LEFT.lock();
    let at = left.iter().position(|own| own.number == number)?;
    Some(left.remove(at))
}

/// The lamps that the console in front has on, which a new keyboard gets.
pub(crate) fn lamps() -> u8 {
    let front = super::active();
    let terminal = TERMINALS.lock().get(front as usize).cloned().flatten();
    if let Some(terminal) = terminal {
        let state = terminal.state.lock();
        return state.screen.as_ref().map_or(0, |own| own.keyboard.leds());
    }
    let left = LEFT.lock();
    let own = left.iter().find(|own| own.number == front);
    own.map_or(0, |own| {
        own.lamps.unwrap_or(own.locks & VirtualConsole::LAMPS)
    })
}

/// The first console if nobody has changed it.
fn usual() -> VirtualConsole {
    let keys = keymap::Keyboard::default();
    VirtualConsole {
        number: 1,
        mode: keys.mode as u32,
        meta: keys.meta,
        locks: keys.flags,
        lamps: keys.lamps,
        palette: screen::Terminal::new(1, 1, 0).palette(),
        font: None,
    }
}

impl Screen {
    /// It as console `number`, without its font.
    fn recorded(&self, number: u32) -> VirtualConsole {
        VirtualConsole {
            number,
            mode: self.keyboard.mode as u32,
            meta: self.keyboard.meta,
            locks: self.keyboard.flags,
            lamps: self.keyboard.lamps,
            palette: self.cells.palette(),
            font: None,
        }
    }

    /// Has it be as `left`, but for the font.
    pub(super) fn go_on_as(&mut self, left: &VirtualConsole) {
        let keys = &mut self.keyboard;
        keys.mode = Mode::decode(left.mode.into()).unwrap_or(keys.mode);
        keys.meta = left.meta;
        keys.flags = left.locks;
        keys.lamps = left.lamps;
        self.cells.set_palette(left.palette);
    }
}

impl Face {
    /// The font that `left` has, if there is a screen to show it.
    pub(super) fn left(left: Option<&VirtualConsole>) -> Option<Arc<Face>> {
        let font = left?.font.as_ref()?;
        display::get()?;
        Some(Arc::new(Face::again(font)))
    }
}

fn with_font(own: VirtualConsole, face: &Arc<Face>) -> Result<VirtualConsole> {
    let is_usual = Arc::ptr_eq(face, &Face::builtin());
    let font = (!is_usual).then(|| face.recorded()).transpose()?;
    Ok(VirtualConsole { font, ..own })
}

/// Another one like `own`. There may be little memory.
fn copy(own: &VirtualConsole) -> Result<VirtualConsole> {
    let font = own.font.as_ref().map(|font| {
        Ok(ConsoleFont {
            glyphs: Bytes(list(&font.glyphs.0)?),
            characters: list(&font.characters)?,
            ..*font
        })
    });
    let font = font.transpose()?;
    Ok(VirtualConsole { font, ..*own })
}

/// Another list of the same `items`. There may be little memory.
pub(super) fn list<T: Copy>(items: &[T]) -> Result<Vec<T>> {
    let mut all = list_of(items.len())?;
    all.extend_from_slice(items);
    Ok(all)
}
