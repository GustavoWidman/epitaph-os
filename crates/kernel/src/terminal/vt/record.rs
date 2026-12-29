//! The virtual consoles as the next kernel gets them: what programs changed of
//! them and of the keyboard, and which of them has a say in what is in front.
//! What is on a screen goes along if a program has that console as its
//! terminal. That of any other console stays behind.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::Ordering;

use abi::{Errno, Winsize};
use handover::{
    parts::{self, ConsoleControl, ConsoleFont, Consoles, VirtualConsole},
    Bytes, Record, Why,
};
use keymap::{Mode, Typing};
use vfs::{OpenFile, Result};

use super::{
    font::{self, Face},
    keyboard,
    switch::{self, LOCKED},
    Foreground, Screen, ACTIVE, BLANK, HISTORY, LAST, NO_SCREEN, REDIRECT, TERMINALS,
};
use crate::{
    display, input,
    kexec::{
        memory::{gather, list_of, push},
        programs::refused,
    },
    sync::{IrqSpinLock, Mutex},
    terminal::{signal_group, Terminal},
};

/// Those of the last kernel that nobody has used under this one.
static LEFT: Mutex<Vec<Left>> = Mutex::new(Vec::new());

/// A console of the last kernel.
pub(super) struct Left {
    pub(super) settings: VirtualConsole,
    /// There if it was the terminal of a program.
    pub(super) shown: Option<Shown>,
}

/// What was on the screen of a console, and what somebody typed there.
pub(super) struct Shown {
    cells: screen::Terminal,
    is_whole: bool,
    typing: Typing,
}

/// Which messages go to the console that shows them. One that goes on with what
/// was on its screen has shown those of the last kernel, and none of this one
/// may come in between.
enum Messages {
    All,
    None,
    From(klog::Cursor),
}

static MESSAGES: IrqSpinLock<Messages> = IrqSpinLock::new(Messages::All);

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
                let (own, face) = (screen.settings(number), screen.face.clone());
                drop(state);
                with_font(own, &face)?
            }
            None => match left.iter().find(|own| own.settings.number == number) {
                Some(own) => copy(&own.settings)?,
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

/// Adds the screen of `terminal`, which is a virtual console and has this
/// `number` in `record`.
pub(crate) fn leave_screen(terminal: &Terminal, number: u32, record: &mut Record) -> Result<()> {
    let mut copy = screen::Copy::default();
    let mut own = loop {
        let (recorded, columns) = {
            let state = terminal.state.lock();
            let screen = state.screen.as_ref().ok_or(Errno::EIO)?;
            if screen.graphics {
                drop(state);
                let console = terminal.dev.minor;
                return Err(refused(&format_args!("tty{console} is in graphics mode")));
            }
            (screen.recorded(number, &mut copy), screen.cells.cols())
        };
        match recorded {
            Some(own) => break own,
            None => copy.make_room(columns).map_err(|_| Errno::ENOMEM)?,
        }
    };
    let is_put = copy.put_into(&mut own, &mut record.screen_texts);
    is_put.map_err(|_| Errno::ENOMEM)?;
    push(&mut record.screens, own)
}

/// Adds who has a say in what is in front, if anybody has or hears of that
/// through one of `files`, which are in the order of their numbers. `record`
/// has the terminals.
pub(crate) fn leave_control<'a>(
    files: impl Iterator<Item = (u32, &'a Arc<OpenFile>)>,
    record: &mut Record,
) -> Result<()> {
    let mut hearers = Vec::new();
    for (number, _) in files.filter(|(_, file)| file.is_ops::<Foreground>()) {
        push(&mut hearers, number)?;
    }
    let mut modes = Vec::new();
    for number in 1..=LAST {
        let terminal = TERMINALS.lock().get(number as usize).cloned().flatten();
        if let Some(own) = terminal.and_then(|own| switch::recorded(&own)) {
            push(&mut modes, own)?;
        }
    }
    let front = super::active();
    let is_used = record
        .terminals
        .iter()
        .any(|own| own.console() == Some(front));
    let mut held = Vec::new();
    if is_used && keyboard::reads_numbers(front) {
        gather(&mut held, input::each_held)?;
    }
    let control = ConsoleControl {
        is_blank: BLANK.load(Ordering::Acquire),
        held,
        modes,
        hearers,
    };
    let is_usual = !control.is_blank
        && control.held.is_empty()
        && control.modes.is_empty()
        && control.hearers.is_empty();
    record.console_control = (!is_usual).then_some(control);
    Ok(())
}

/// The consoles in graphics mode that are the terminal of a program or that one
/// controls. The next kernel shows only text.
pub(crate) fn in_graphics_mode() -> impl Iterator<Item = u32> {
    (1..=LAST).filter(|&number| {
        let terminal = TERMINALS.lock().get(number as usize).cloned().flatten();
        terminal.is_some_and(|terminal| {
            let state = terminal.state.lock();
            let is_used = state.ends.in_use() || state.session.is_some();
            let screen = state.screen.as_ref();
            screen.is_some_and(|own| own.graphics && (is_used || own.mode.is_controlled()))
        })
    })
}

/// Has the consoles be as `record` says, each once somebody uses it. That is
/// before any driver has found a keyboard or a screen shows a console.
pub(crate) fn expect(record: &Record) -> core::result::Result<(), Why> {
    let Some(all) = &record.consoles else {
        return Ok(());
    };
    ACTIVE.store(all.front, Ordering::Release);
    REDIRECT.store(all.shows_log, Ordering::Release);
    LOCKED.store(all.is_locked, Ordering::Release);
    keyboard::go_on(all.repeat, all.keys.as_ref());
    let settings = record.virtual_consoles.iter().cloned();
    let mut left: Vec<_> = settings
        .map(|settings| Left {
            settings,
            shown: None,
        })
        .collect();
    let mut shows_messages = false;
    for own in &record.screens {
        let mut terminals = record.terminals.iter();
        let terminal = terminals.find(|terminal| terminal.number == own.terminal);
        let number = terminal.and_then(parts::Terminal::console);
        let number = number.ok_or(Why::Value("a screen without a console"))?;
        let texts = [false, true].map(|is_hidden| record.text_of(own.terminal, is_hidden));
        let shown = Shown {
            cells: screen::Terminal::left(own, texts, HISTORY)?,
            is_whole: own.is_whole,
            typing: typing_again(&own.typing),
        };
        let at = left.iter().position(|left| left.settings.number == number);
        let at = at.unwrap_or_else(|| {
            left.push(Left {
                settings: VirtualConsole { number, ..usual() },
                shown: None,
            });
            left.len() - 1
        });
        left[at].shown = Some(shown);
        shows_messages |= number == shows_log(all);
    }
    *LEFT.lock() = left;
    *MESSAGES.lock() = match shows_messages {
        true => Messages::None,
        false => Messages::All,
    };
    Ok(())
}

/// The console that shows what the kernel says.
fn shows_log(all: &Consoles) -> u32 {
    match all.shows_log {
        0 => all.front,
        number => number,
    }
}

/// Has those who have a say in what is in front have it again, and the keys
/// come up that are down. The programs of `record` are there, but none of them
/// runs.
pub(crate) fn go_on(record: &Record) {
    for own in &record.screens {
        let mut terminals = record.terminals.iter();
        let terminal = terminals.find(|terminal| terminal.number == own.terminal);
        if let Some(number) = terminal.and_then(parts::Terminal::console) {
            tell_size(number, [own.columns, own.rows]);
        }
    }
    if let Some(control) = &record.console_control {
        // Without `..`, as whoever adds a field has to see to it here.
        let ConsoleControl {
            is_blank,
            held,
            modes,
            // They were opened as such.
            hearers: _,
        } = control;
        BLANK.store(*is_blank, Ordering::Release);
        modes.iter().for_each(switch::go_on);
        // Nobody knows whether the keyboard still has them down.
        held.iter().for_each(|&code| keyboard::key(code, 0));
    }
    let mut messages = MESSAGES.lock();
    if let Messages::None = *messages {
        *messages = Messages::From(crate::log::end());
    }
    drop(messages);
    super::changed(super::active());
}

/// Tells the programs on console `number` that it has another size than its
/// `last` one, if it has.
fn tell_size(number: u32, last: [u32; 2]) {
    let Ok(terminal) = super::get(number) else {
        return;
    };
    let (signal, group) = {
        let mut state = terminal.state.lock();
        let Some(screen) = &state.screen else {
            return;
        };
        if screen.size().map(|side| side as u32) == last {
            return;
        }
        let size = screen.window();
        (state.tty.set_window_size(size), state.foreground())
    };
    if let Some(signal) = signal {
        signal_group(group, signal);
    }
}

/// `cursor` or where else to go on with the messages, or None if the console
/// that shows them takes none yet.
pub(super) fn next_message(cursor: &mut klog::Cursor) -> Option<&mut klog::Cursor> {
    let mut messages = MESSAGES.lock();
    match *messages {
        Messages::All => {}
        Messages::None => return None,
        Messages::From(first) => {
            *cursor = first;
            *messages = Messages::All;
        }
    }
    Some(cursor)
}

/// What the last kernel left of console `number`, once.
pub(super) fn take(number: u32) -> Option<Left> {
    let mut left = LEFT.lock();
    let at = left.iter().position(|own| own.settings.number == number)?;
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
    let own = left.iter().find(|own| own.settings.number == front);
    own.map_or(0, |Left { settings: own, .. }| {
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
    /// What programs changed of it as console `number`, without its font.
    fn settings(&self, number: u32) -> VirtualConsole {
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

    /// What is on it as the terminal with this `number`. `None` without room in
    /// `copy`.
    fn recorded(&self, number: u32, copy: &mut screen::Copy) -> Option<parts::Screen> {
        let Typing {
            locks,
            sticky,
            composes,
            accent,
            number: digits,
        } = self.keyboard.typing;
        Some(parts::Screen {
            terminal: number,
            is_whole: self.size() == whole_size(&self.face),
            typing: parts::Typing {
                locks,
                sticky,
                composes,
                accent,
                number: digits,
            },
            ..self.cells.recorded(copy)?
        })
    }

    /// Its columns and rows.
    fn size(&self) -> [usize; 2] {
        [self.cells.cols(), self.cells.rows()]
    }

    /// The same as a terminal has it.
    pub(super) fn window(&self) -> Winsize {
        let [columns, rows] = self.size();
        font::window(columns, rows, &self.face)
    }

    /// Has it be as `left`, but for the font. What was on it is cut off where
    /// the screen of the machine ends, or gets more room if it took all of it.
    pub(super) fn go_on_as(&mut self, left: Left) {
        let Left {
            settings: left,
            shown,
        } = left;
        if let Some(shown) = shown {
            let Shown {
                cells,
                is_whole,
                typing,
            } = shown;
            self.cells = cells;
            self.keyboard.typing = typing;
            if display::get().is_some() {
                let (last, whole) = (self.size(), whole_size(&self.face));
                let size = match is_whole {
                    true => whole,
                    false => [last[0].min(whole[0]), last[1].min(whole[1])],
                };
                // Even the same size would have the whole page scroll again.
                if size != last {
                    self.cells.resize(size[0], size[1]);
                }
            }
        }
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
    pub(super) fn left(left: Option<&Left>) -> Option<Arc<Face>> {
        let font = left?.settings.font.as_ref()?;
        display::get()?;
        Some(Arc::new(Face::again(font)))
    }
}

fn typing_again(own: &parts::Typing) -> Typing {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::Typing {
        locks,
        sticky,
        composes,
        accent,
        number,
    } = *own;
    Typing {
        locks,
        sticky,
        composes,
        accent,
        number,
    }
}

/// How many columns and rows of characters of `face` a console has that nobody
/// gave another size.
pub(super) fn whole_size(face: &Face) -> [usize; 2] {
    match display::get() {
        Some(display) => [display.width / face.width, display.height / face.height],
        None => [NO_SCREEN.ws_col.into(), NO_SCREEN.ws_row.into()],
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
