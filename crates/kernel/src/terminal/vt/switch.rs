//! Switching is serialized separately from output. A signal is always sent
//! without the tty lock, and a weak reference cannot follow a reused PID.
use super::{active, changed, get, Terminal, ACTIVE, LAST, SWITCHES, TERMINALS};
use crate::{
    poll::Head,
    process::{
        self,
        signal::{self, Restart, SI_KERNEL},
        Life, Process,
    },
    sync::{IrqSpinLock, Mutex},
    uaccess,
};
use abi::{Errno, Signal};
use alloc::sync::{Arc, Weak};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use spin::Once;
use vfs::{PollEvents, Result};

static SERIALIZE: Mutex<()> = Mutex::new(());
static LOCKED: AtomicBool = AtomicBool::new(false);
// One bit per VT_PROCESS terminal. Most process exits have no owner to check.
static CONTROLLED: AtomicU64 = AtomicU64::new(0);
/// Switches observed by readers of tty0/active.
pub(super) static GENERATION: AtomicU32 = AtomicU32::new(0);
static EVENTS: IrqSpinLock<[[u32; 4]; 4]> = IrqSpinLock::new([[0; 4]; 4]);

/// Linux vt_mode, the process that installed it and a release awaiting reply.
#[derive(Default, Clone)]
pub(super) struct Mode {
    bytes: [u8; 8],
    owner: Weak<Process>,
    pending: Option<u32>,
}

fn head() -> &'static Arc<Head> {
    static HEAD: Once<Arc<Head>> = Once::new();
    HEAD.call_once(|| Arc::new(Head::new()))
}

/// Publish a switch, blanking change or resize for VT_WAITEVENT.
pub(super) fn event(kind: u32, old: u32, new: u32) {
    let mut events = EVENTS.lock();
    let slot = &mut events[kind.trailing_zeros() as usize];
    *slot = [slot[0].wrapping_add(1), kind, old, new];
    drop(events);
    head().notify(PollEvents::IN);
}

fn wait_event(arg: u64) -> Result<()> {
    let mask: u32 = uaccess::read(arg)?;
    if mask & !15 != 0 {
        return Err(Errno::EINVAL);
    }
    let before = *EVENTS.lock();
    let result = head()
        .wait(PollEvents::IN, None, Restart::Sys, || {
            EVENTS
                .lock()
                .iter()
                .zip(before)
                .find_map(|(&[seq, kind, old, new], was)| {
                    (seq != was[0] && mask & kind != 0).then_some([kind, old, new, 0, 0, 0, 0])
                })
        })?
        .ok_or(Errno::EINTR)?;
    uaccess::write_all(arg, &result)
}

fn install(terminal: &Terminal, arg: u64) -> Result<()> {
    let mut bytes = [0; 8];
    uaccess::copy_from_user(arg, &mut bytes)?;
    if bytes[0] > 1 {
        return Err(Errno::EINVAL);
    }
    bytes[6..].fill(0);
    let mode = Mode {
        bytes,
        owner: Arc::downgrade(process::current().process()),
        pending: None,
    };
    let _guard = SERIALIZE.lock();
    let bit = 1 << terminal.dev.minor;
    if bytes[0] == 1 {
        CONTROLLED.fetch_or(bit, Ordering::Release);
    } else {
        CONTROLLED.fetch_and(!bit, Ordering::Release);
    }
    terminal.state.lock().screen.as_mut().unwrap().mode = mode;
    Ok(())
}

fn notify(mode: &Mode, offset: usize) -> bool {
    let Some(owner) = mode.owner.upgrade() else {
        return false;
    };
    if !matches!(owner.life(), Life::Running | Life::Stopped(_)) {
        return false;
    }
    let number = u16::from_ne_bytes([mode.bytes[offset], mode.bytes[offset + 1]]) as u32;
    signal::valid(number)
        && signal::send_process(&owner, signal::info(Signal(number), SI_KERNEL)).is_ok()
}

fn finish(to: u32) -> Result<()> {
    let target = get(to)?;
    let from = ACTIVE.swap(to, Ordering::AcqRel);
    let mode = target.state.lock().screen.as_ref().unwrap().mode.clone();
    if mode.bytes[0] == 1 && !notify(&mode, 4) {
        reset(&target);
    }
    GENERATION.fetch_add(1, Ordering::Release);
    if let Some(watchers) = SWITCHES.get() {
        watchers.notify(PollEvents::PRI | PollEvents::ERR);
    }
    super::keyboard::update_leds(&target);
    changed(to);
    event(1, from, to);
    Ok(())
}

fn reset(terminal: &Terminal) {
    let mut state = terminal.state.lock();
    let screen = state.screen.as_mut().unwrap();
    CONTROLLED.fetch_and(!(1 << terminal.dev.minor), Ordering::Release);
    screen.mode = Mode::default();
    screen.graphics = false;
    screen.keyboard.mode = keymap::Mode::Unicode;
}

/// Request the foreground, leaving it to the owner to release the screen.
pub(super) fn activate(to: u32) -> Result<()> {
    valid(to)?;
    let _guard = SERIALIZE.lock();
    get(to)?;
    if to == active() || LOCKED.load(Ordering::Acquire) {
        return Ok(());
    }
    let old = get(0)?;
    let mode = {
        let mut state = old.state.lock();
        let screen = state.screen.as_mut().unwrap();
        if screen.mode.bytes[0] == 1 {
            screen.mode.pending = Some(to);
            Some(screen.mode.clone())
        } else if screen.graphics {
            return Ok(());
        } else {
            None
        }
    };
    if let Some(mode) = mode {
        if notify(&mode, 2) {
            return Ok(());
        }
        reset(&old);
    }
    finish(to)
}

fn release(terminal: &Terminal, answer: u64) -> Result<()> {
    let _guard = SERIALIZE.lock();
    let to = {
        let mut state = terminal.state.lock();
        let mode = &mut state.screen.as_mut().unwrap().mode;
        if mode.bytes[0] != 1 {
            return Err(Errno::EINVAL);
        }
        mode.pending.take()
    };
    match to {
        Some(to) if answer != 0 => finish(to),
        Some(_) => Ok(()),
        None if answer == 2 => Ok(()),
        None => Err(Errno::EINVAL),
    }
}

/// Never leave a pending switch dependent on a departed controller.
pub(crate) fn departed(owner: &Arc<Process>) {
    if CONTROLLED.load(Ordering::Acquire) == 0 {
        return;
    }
    let _guard = SERIALIZE.lock();
    let mut controlled = CONTROLLED.load(Ordering::Acquire);
    while controlled != 0 {
        let index = controlled.trailing_zeros() as usize;
        controlled &= controlled - 1;
        let terminal = TERMINALS.lock()[index].clone();
        let Some(tty) = terminal.as_ref() else {
            continue;
        };
        let mode = tty.state.lock().screen.as_ref().unwrap().mode.clone();
        if mode.bytes[0] == 1 && mode.owner.ptr_eq(&Arc::downgrade(owner)) {
            reset(tty);
            changed(tty.dev.minor);
            if let Some(to) = mode.pending {
                let _ = finish(to);
            }
        }
    }
}

/// Drop process control on vhangup.
pub(crate) fn hung_up(terminal: &Terminal) {
    let _guard = SERIALIZE.lock();
    let pending = terminal.state.lock().screen.as_ref().unwrap().mode.pending;
    reset(terminal);
    changed(terminal.dev.minor);
    if let Some(to) = pending {
        let _ = finish(to);
    }
}

fn valid(n: u32) -> Result<()> {
    if (1..=LAST).contains(&n) {
        Ok(())
    } else {
        Err(Errno::ENXIO)
    }
}

fn busy(n: u32) -> bool {
    TERMINALS
        .lock()
        .get(n as usize)
        .and_then(Option::as_ref)
        .is_some_and(|tty| tty.state.lock().ends.in_use())
}

fn deallocate(n: u32) -> Result<()> {
    if n > LAST {
        return Err(Errno::ENXIO);
    }
    let _guard = SERIALIZE.lock();
    let _allocation = super::ALLOCATION.lock();
    let mut removed = alloc::vec::Vec::new();
    let mut terminals = TERMINALS.lock();
    for (index, entry) in terminals.iter_mut().enumerate().skip(1) {
        let number = index as u32;
        if n != 0 && n != number {
            continue;
        }
        if number == active() || entry.as_ref().is_some_and(|tty| Arc::strong_count(tty) > 1) {
            if n != 0 {
                return Err(Errno::EBUSY);
            }
        } else if number != 1 && entry.is_some() {
            CONTROLLED.fetch_and(!(1 << number), Ordering::Release);
            *entry = None;
            removed.push(number);
        }
    }
    drop(terminals);
    super::vcs::withdraw(&removed);
    Ok(())
}

/// Terminal switching and process control requests.
pub(super) fn ioctl(terminal: &Terminal, cmd: u32, arg: u64) -> Result<u64> {
    let number = arg as u32;
    match cmd {
        0x5600 => {
            let free = (1..=LAST).find(|&n| !busy(n)).map_or(-1, |n| n as i32);
            uaccess::write(arg, &free)?;
        }
        0x5601 => {
            let mode = terminal.state.lock().screen.as_ref().unwrap().mode.bytes;
            uaccess::copy_to_user(arg, &mode)?;
        }
        0x5602 => install(terminal, arg)?,
        0x5603 => {
            let mut mask = 1u16;
            for n in 1..16 {
                if busy(n) {
                    mask |= 1 << n
                }
            }
            uaccess::write_all(arg, &[active() as u16, 0, mask])?;
        }
        0x5605 => release(terminal, arg)?,
        0x5606 => activate(number)?,
        0x5607 => {
            valid(number)?;
            head().wait(PollEvents::IN, None, Restart::Sys, || {
                (active() == number).then_some(())
            })?;
        }
        0x5608 => deallocate(number)?,
        0x5609 | 0x560a => {
            let [rows, cols] = uaccess::read::<[u16; 2]>(arg)?;
            let terminals = TERMINALS.lock().clone();
            for tty in terminals.iter().flatten() {
                super::font::resize(tty, rows, cols, None)?;
            }
        }
        0x560b | 0x560c => {
            process::require(cred::Capability::SysTtyConfig)?;
            LOCKED.store(cmd == 0x560b, Ordering::Release);
        }
        0x560d => uaccess::write(arg, &0u16)?,
        0x560e => wait_event(arg)?,
        0x560f => {
            let to = uaccess::read::<u32>(arg)?;
            valid(to)?;
            install(get(to)?.as_ref(), arg + 4)?;
            activate(to)?;
        }
        0x80085610 => {
            let result = {
                let state = terminal.state.lock();
                let cells = &state.screen.as_ref().unwrap().cells;
                let (x, y, _) = cells.cursor();
                [cells.rows() as u16, cells.cols() as u16, y as u16, x as u16]
            };
            uaccess::write_all(arg, &result)?;
        }
        _ => return Err(Errno::ENOTTY),
    }
    Ok(0)
}
