//! Keyboard modes and lamps belong to a console. The tables that loadkeys
//! installs apply to the whole keyboard.
use super::command::*;
use super::{record, Terminal};
use crate::{input, kexec::memory::list_of, procfs::settings, sync::Mutex, uaccess};
use abi::Errno;
use alloc::{vec, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use handover::{
    parts::{KeyTable, KeyText, Keymap},
    Bytes,
};
use keymap::{Action, Mode, Modifiers, Tables, K_SAK, META_BIT, META_ESCAPE};
use vfs::Result;

fn layout() -> &'static Mutex<Tables> {
    static TABLES: spin::Once<Mutex<Tables>> = spin::Once::new();
    TABLES.call_once(|| Mutex::new(Tables::us()))
}
/// Whether a program changed the tables, or one under the last kernel.
static IS_CHANGED: AtomicBool = AtomicBool::new(false);
static MODIFIERS: Mutex<Modifiers> = Mutex::new(Modifiers::new());
/// Whether Ctrl+Alt+Delete restarts the machine at once, unless it is 0: init
/// gets a `SIGINT` then. `/proc/sys/kernel/ctrl-alt-del` shows it.
pub(crate) static REBOOT: AtomicI32 = AtomicI32::new(1);
static REPEAT: Mutex<[u32; 2]> = Mutex::new([250, 33]);

fn change<T>(edit: impl FnOnce(&mut Tables) -> T) {
    let mut tables = layout().lock();
    edit(&mut tables);
    IS_CHANGED.store(true, Ordering::Relaxed);
}

/// What the keys do, if a program changed that.
pub(super) fn recorded() -> Result<Option<Keymap>> {
    if !IS_CHANGED.load(Ordering::Relaxed) {
        return Ok(None);
    }
    let own = layout().lock();
    let mut tables = list_of(own.maps().len())?;
    for (modifiers, keys) in own.maps() {
        tables.push(KeyTable {
            modifiers,
            symbols: record::list(keys)?,
        });
    }
    let mut texts = list_of(own.functions.len())?;
    for (&number, text) in &own.functions {
        texts.push(KeyText {
            number,
            text: Bytes(record::list(text)?),
        });
    }
    let accents = record::list(&own.accents)?;
    Ok(Some(Keymap {
        tables,
        texts,
        accents,
    }))
}

/// Has held keys `repeat` like that, and the keys do what `left` says.
pub(super) fn go_on(repeat: [u32; 2], left: Option<&Keymap>) {
    *REPEAT.lock() = repeat;
    let Some(left) = left else {
        return;
    };
    change(|tables| {
        *tables = Tables::default();
        for table in &left.tables {
            if let Ok(symbols) = table.symbols[..].try_into() {
                tables.set_map(table.modifiers, symbols);
            }
        }
        let texts = left.texts.iter();
        tables.functions = texts.map(|own| (own.number, own.text.0.clone())).collect();
        tables.accents = left.accents.clone();
    });
}

/// How the keys of a new keyboard repeat.
pub(crate) fn repeat() -> [u32; 2] {
    *REPEAT.lock()
}

fn accents(cmd: u32, arg: u64) -> Result<()> {
    let unicode = cmd >= KDGKBDIACRUC;
    if cmd & 1 == 0 {
        let entries = layout().lock().accents.clone();
        uaccess::write(arg, &(entries.len() as u32))?;
        if unicode {
            uaccess::write_all(arg + 4, &entries)?;
        } else {
            let bytes: Vec<u8> = entries
                .into_iter()
                .flatten()
                .map(|scalar| scalar as u8)
                .collect();
            uaccess::copy_to_user(arg + 4, &bytes)?;
        }
    } else {
        let count = uaccess::read::<u32>(arg)? as usize;
        if count >= 256 {
            return Err(Errno::EINVAL);
        }
        let mut entries = vec![[0u32; 3]; count];
        if unicode {
            uaccess::read_all(arg + 4, &mut entries)?;
        } else {
            let data = uaccess::read_vec(arg + 4, 3 * count)?;
            for (out, &bytes) in entries.iter_mut().zip(data.as_chunks::<3>().0) {
                *out = bytes.map(u32::from);
            }
        }
        change(|tables| tables.accents = entries);
    }
    Ok(())
}

fn tables(cmd: u32, arg: u64) -> Result<()> {
    match cmd {
        KDGKBENT | KDSKBENT => {
            let index = uaccess::read::<[u8; 2]>(arg)?;
            if cmd == KDGKBENT {
                let value = layout().lock().get(index);
                uaccess::write(arg + 2, &value)?;
            } else {
                let value = uaccess::read::<u16>(arg + 2)?;
                // Changing either side of a secure attention binding is privileged.
                let mut tables = layout().lock();
                if value == K_SAK || tables.get(index) == K_SAK {
                    crate::process::require(cred::Capability::SysAdmin)?;
                }
                tables.set(index, value);
                IS_CHANGED.store(true, Ordering::Relaxed);
            }
        }
        KDGKBSENT => {
            let key = uaccess::read::<u8>(arg)?;
            let mut string = layout()
                .lock()
                .functions
                .get(&key)
                .cloned()
                .unwrap_or_default();
            string.push(0);
            uaccess::copy_to_user(arg + 1, &string)?;
        }
        KDSKBSENT => {
            let key = uaccess::read::<u8>(arg)?;
            let mut string = uaccess::read_vec(arg + 1, 512)?;
            let len = string
                .iter()
                .position(|&byte| byte == 0)
                .ok_or(Errno::EINVAL)?;
            string.truncate(len);
            change(|tables| tables.functions.insert(key, string));
        }
        KDGKBDIACR | KDSKBDIACR | KDGKBDIACRUC | KDSKBDIACRUC => accents(cmd, arg)?,
        KDKBDREP => {
            let requested = uaccess::read::<[i32; 2]>(arg)?;
            let mut repeat = REPEAT.lock();
            for (old, new) in repeat.iter_mut().zip(requested) {
                if new > 0 {
                    *old = new as u32
                }
            }
            let settings = *repeat;
            drop(repeat);
            input::configure(None, Some(settings));
            uaccess::write(arg, &settings)?;
        }
        _ => return Err(Errno::ENOTTY),
    }
    Ok(())
}

/// Per-terminal keyboard settings and shared key tables.
pub(super) fn ioctl(tty: &Terminal, cmd: u32, arg: u64) -> Result<()> {
    let mut state = tty.state.lock();
    let kb = &mut state.screen.as_mut().unwrap().keyboard;
    let value = match cmd {
        KDGETLED => u32::from(kb.leds()),
        KDGKBTYPE => 2,
        KDGKBMODE => kb.mode as u32,
        KDGKBMETA => kb.meta,
        KDGKBLED => u32::from(kb.flags),
        KDSETLED | KDSKBLED => {
            if cmd == KDSETLED {
                kb.lamps = (arg < 8).then_some(arg as u8)
            } else if arg & !0x77 == 0 {
                kb.flags = arg as u8
            } else {
                return Err(Errno::EINVAL);
            }
            let leds = kb.leds();
            drop(state);
            if tty.dev.minor == super::active() {
                input::configure(Some(leds), None);
            }
            return Ok(());
        }
        KDSKBMODE => {
            kb.mode = Mode::decode(arg).ok_or(Errno::EINVAL)?;
            return state.tty.flush(abi::FlushQueue::TCIFLUSH);
        }
        KDSKBMETA => {
            kb.meta = u32::try_from(arg)
                .ok()
                .filter(|value| matches!(*value, META_BIT | META_ESCAPE))
                .ok_or(Errno::EINVAL)?;
            return Ok(());
        }
        _ => {
            drop(state);
            return tables(cmd, arg);
        }
    };
    drop(state);
    match cmd {
        KDGETLED | KDGKBTYPE | KDGKBLED => uaccess::write(arg, &(value as u8)),
        _ => uaccess::write(arg, &value),
    }
}

/// The initial PID namespace's reboot policy.
pub(crate) fn set_reboot(reboot: bool) {
    settings::keep("kernel/ctrl-alt-del");
    REBOOT.store(reboot.into(), Ordering::Release);
}

/// Physical modifiers held, including across a switch.
pub(super) fn modifiers() -> u8 {
    MODIFIERS.lock().mask()
}

/// Whether the program on console `number` reads the numbers of keys, and so
/// hears of each that somebody lets go.
pub(super) fn reads_numbers(number: u32) -> bool {
    let terminal = super::TERMINALS.lock().get(number as usize).cloned();
    terminal.flatten().is_some_and(|terminal| {
        let state = terminal.state.lock();
        let mode = state.screen.as_ref().map(|own| own.keyboard.mode);
        matches!(mode, Some(Mode::Raw | Mode::MediumRaw))
    })
}

/// Update every attached keyboard on a console switch.
pub(super) fn update_leds(tty: &Terminal) {
    let leds = tty.state.lock().screen.as_ref().unwrap().keyboard.leds();
    input::configure(Some(leds), None);
}

/// Handle a Linux key code and value (0 release, 1 press, 2 repeat) in driver context.
pub(crate) fn key(code: u8, value: i32) {
    let Ok(terminal) = super::get(0) else { return };
    let (action, leds, flags) = {
        let tables = layout().lock();
        let mut modifiers = MODIFIERS.lock();
        let mut state = terminal.state.lock();
        let screen = state.screen.as_mut().unwrap();
        let kb = &mut screen.keyboard;
        kb.keypad = screen.cells.keypad;
        kb.cursor = screen.cells.application_cursor;
        let old = kb.leds();
        let action = modifiers.event(&tables, kb, code, value);
        (action, (old != kb.leds()).then_some(kb.leds()), kb.flags)
    };
    if leds.is_some() {
        input::configure(leds, None)
    }
    match action {
        Action::None => {}
        Action::Input(bytes) => {
            let mut keys = bytes.into_iter();
            terminal.receive(|_| keys.next());
        }
        Action::Switch(to) => {
            let _ = super::switch::activate(to.into());
        }
        Action::Adjacent(direction) => {
            let current = super::active() as i32;
            let next = {
                let terminals = super::TERMINALS.lock();
                (1..=63)
                    .map(|step| (current - 1 + direction * step).rem_euclid(63) as usize + 1)
                    .find(|&index| terminals.get(index).is_some_and(Option::is_some))
            };
            if let Some(to) = next {
                let _ = super::switch::activate(to as u32);
            }
        }
        Action::Scroll(direction) => {
            let mut state = terminal.state.lock();
            let cells = &mut state.screen.as_mut().unwrap().cells;
            cells.scroll(direction * (cells.rows() as i32 / 2));
            drop(state);
            super::changed(terminal.dev.minor);
        }
        Action::Hold => {
            let flow = if flags & 1 == 0 {
                abi::Flow::TCOON
            } else {
                abi::Flow::TCOOFF
            };
            let _ = terminal.change(|state, _| state.tty.flow(flow));
        }
        Action::SysRq(key) => crate::sysrq::run_typed(key),
        Action::Reboot => {
            use crate::process::{self, signal};
            if REBOOT.load(Ordering::Acquire) != 0 {
                crate::power::reset()
            }
            if let Some(init) = process::find(1) {
                let _ = signal::send_process(
                    &init,
                    signal::info(abi::Signal::SIGINT, signal::SI_KERNEL),
                );
            }
        }
    }
}
