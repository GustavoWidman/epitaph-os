//! Switching is serialized separately from output. A signal is always sent
//! without the tty lock, and a weak reference cannot follow a reused PID.
use super::command::*;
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
use handover::parts::{ConsoleController, ConsoleMode};
use spin::Once;
use vfs::{PollEvents, Result};

static SERIALIZE: Mutex<()> = Mutex::new(());
pub(super) static LOCKED: AtomicBool = AtomicBool::new(false);
// One bit per VT_PROCESS terminal. Most process exits have no owner to check.
static CONTROLLED: AtomicU64 = AtomicU64::new(0);
/// Switches observed by readers of tty0/active.
pub(super) static GENERATION: AtomicU32 = AtomicU32::new(0);
static EVENTS: IrqSpinLock<[[u32; 4]; 4]> = IrqSpinLock::new([[0; 4]; 4]);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
enum Control {
    #[default]
    Automatic = 0,
    Process = 1,
}

/// Linux vt_mode. The unused forced-release signal reads back as zero.
#[derive(Default, Clone, Copy)]
struct VtMode {
    control: Control,
    wait: u8,
    release: u16,
    acquire: u16,
}

impl VtMode {
    fn read(arg: u64) -> Result<Self> {
        let [flags, release, acquire, _] = uaccess::read::<[u16; 4]>(arg)?;
        let [mode, wait] = flags.to_ne_bytes();
        let control = match mode {
            0 => Control::Automatic,
            1 => Control::Process,
            _ => return Err(Errno::EINVAL),
        };
        Ok(Self {
            control,
            wait,
            release,
            acquire,
        })
    }

    fn write(self, arg: u64) -> Result<()> {
        let flags = u16::from_ne_bytes([self.control as u8, self.wait]);
        uaccess::write_all(arg, &[flags, self.release, self.acquire, 0])
    }
}

/// Switching policy, the process that installed it and a pending destination.
#[derive(Default, Clone)]
pub(super) struct Mode {
    settings: VtMode,
    owner: Weak<Process>,
    pending: Option<u32>,
}

impl Mode {
    /// Whether a process has a say in when the console leaves the front.
    pub(super) fn is_controlled(&self) -> bool {
        self.settings.control == Control::Process
    }
}

/// What a program set on `terminal` with `VT_SETMODE`, or None if nobody did.
pub(super) fn recorded(terminal: &Terminal) -> Option<ConsoleMode> {
    let Mode {
        settings,
        owner,
        pending,
    } = terminal.state.lock().screen.as_ref()?.mode.clone();
    let VtMode {
        control,
        wait,
        release,
        acquire,
    } = settings;
    let owner = owner.upgrade().filter(|owner| lives(owner));
    let controller = match (control, owner) {
        (Control::Automatic, _) if (wait, release, acquire) == (0, 0, 0) => return None,
        (Control::Automatic, _) => None,
        (Control::Process, Some(owner)) => Some(ConsoleController {
            pid: owner.pid(),
            pending,
        }),
        // The console is as nobody has changed it, or about to be.
        (Control::Process, None) => return None,
    };
    Some(ConsoleMode {
        number: terminal.dev.minor,
        wait,
        release,
        acquire,
        controller,
    })
}

/// Sets what a program of the last kernel had set.
pub(super) fn go_on(left: &ConsoleMode) {
    // Without `..`, as whoever adds a field has to see to it here.
    let ConsoleMode {
        number,
        wait,
        release,
        acquire,
        controller,
    } = left;
    let Ok(terminal) = get(*number) else {
        return;
    };
    let _guard = SERIALIZE.lock();
    let owner = controller.as_ref().and_then(|by| process::find(by.pid));
    let control = match owner {
        Some(_) => Control::Process,
        None => Control::Automatic,
    };
    if control == Control::Process {
        CONTROLLED.fetch_or(1 << *number, Ordering::Release);
    }
    let mode = Mode {
        settings: VtMode {
            control,
            wait: *wait,
            release: *release,
            acquire: *acquire,
        },
        owner: owner.as_ref().map(Arc::downgrade).unwrap_or_default(),
        pending: controller.as_ref().and_then(|by| by.pending),
    };
    let mut state = terminal.state.lock();
    if let Some(screen) = &mut state.screen {
        screen.mode = mode;
    }
}

fn lives(process: &Process) -> bool {
    matches!(process.life(), Life::Running | Life::Stopped(_))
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
    if mask & !(VT_EVENT_SWITCH | VT_EVENT_BLANK | VT_EVENT_UNBLANK | VT_EVENT_RESIZE) != 0 {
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
    let settings = VtMode::read(arg)?;
    let mode = Mode {
        settings,
        owner: Arc::downgrade(process::current().process()),
        pending: None,
    };
    let _guard = SERIALIZE.lock();
    let bit = 1 << terminal.dev.minor;
    if settings.control == Control::Process {
        CONTROLLED.fetch_or(bit, Ordering::Release);
    } else {
        CONTROLLED.fetch_and(!bit, Ordering::Release);
    }
    terminal.state.lock().screen.as_mut().unwrap().mode = mode;
    Ok(())
}

fn notify(mode: &Mode, number: u16) -> bool {
    let Some(owner) = mode.owner.upgrade() else {
        return false;
    };
    if !lives(&owner) {
        return false;
    }
    let number = u32::from(number);
    signal::valid(number)
        && signal::send_process(&owner, signal::info(Signal(number), SI_KERNEL)).is_ok()
}

fn finish(to: u32) -> Result<()> {
    let target = get(to)?;
    let from = {
        let _paint = super::PAINT.lock();
        ACTIVE.swap(to, Ordering::AcqRel)
    };
    let mode = target.state.lock().screen.as_ref().unwrap().mode.clone();
    if mode.settings.control == Control::Process && !notify(&mode, mode.settings.acquire) {
        reset(&target);
    }
    GENERATION.fetch_add(1, Ordering::Release);
    if let Some(watchers) = SWITCHES.get() {
        watchers.notify(PollEvents::PRI | PollEvents::ERR);
    }
    super::keyboard::update_leds(&target);
    changed(to);
    event(VT_EVENT_SWITCH, from, to);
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
        if screen.mode.settings.control == Control::Process {
            screen.mode.pending = Some(to);
            Some(screen.mode.clone())
        } else if screen.graphics {
            return Ok(());
        } else {
            None
        }
    };
    if let Some(mode) = mode {
        if notify(&mode, mode.settings.release) {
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
        if mode.settings.control != Control::Process {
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
        if mode.settings.control == Control::Process && mode.owner.ptr_eq(&Arc::downgrade(owner)) {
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

fn valid(requested: u32) -> Result<()> {
    if (1..=LAST).contains(&requested) {
        Ok(())
    } else {
        Err(Errno::ENXIO)
    }
}

fn busy(requested: u32) -> bool {
    TERMINALS
        .lock()
        .get(requested as usize)
        .and_then(Option::as_ref)
        .is_some_and(|tty| tty.state.lock().ends.in_use())
}

fn deallocate(requested: u32) -> Result<()> {
    if requested > LAST {
        return Err(Errno::ENXIO);
    }
    let _guard = SERIALIZE.lock();
    let _allocation = super::ALLOCATION.lock();
    let mut removed = alloc::vec::Vec::new();
    let mut terminals = TERMINALS.lock();
    for (index, entry) in terminals.iter_mut().enumerate().skip(1) {
        let number = index as u32;
        if requested != 0 && requested != number {
            continue;
        }
        // The worker can retain the old frame across a switch. Its reference
        // does not keep the terminal open.
        let in_use = entry.as_ref().is_some_and(|tty| {
            let state = tty.state.lock();
            state.ends.in_use() || state.session.is_some()
        });
        if number == active() || in_use {
            if requested != 0 {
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

// VT_RESIZEX may specify either grid dimensions or the pixel geometry
// from which to derive them. A nonzero count must agree with the latter.
fn dimension(count: u16, pixels: u16, cell: u16) -> Result<u16> {
    if cell == 0 || pixels == 0 {
        return Ok(count);
    }
    let derived = pixels / cell;
    if derived == 0 || (count != 0 && count != derived) {
        return Err(Errno::EINVAL);
    }
    Ok(derived)
}

fn geometry(cmd: u32, arg: u64) -> Result<[u16; 2]> {
    if cmd == VT_RESIZE {
        return uaccess::read(arg);
    }
    let [rows, cols, height, cell_height, width, cell_width] = uaccess::read::<[u16; 6]>(arg)?;
    if cell_height > 32 {
        return Err(Errno::EINVAL);
    }
    Ok([
        dimension(rows, height, cell_height)?,
        dimension(cols, width, cell_width)?,
    ])
}

/// Terminal switching and process control requests.
pub(super) fn ioctl(terminal: &Terminal, cmd: u32, arg: u64) -> Result<u64> {
    let number = arg as u32;
    match cmd {
        VT_OPENQRY => {
            let free = (1..=LAST)
                .find(|&requested| !busy(requested))
                .map_or(-1, |requested| requested as i32);
            uaccess::write(arg, &free)?;
        }
        VT_GETMODE => {
            let mode = terminal.state.lock().screen.as_ref().unwrap().mode.settings;
            mode.write(arg)?;
        }
        VT_SETMODE => install(terminal, arg)?,
        VT_GETSTATE => {
            let mut mask = 1u16;
            for requested in 1..16 {
                if busy(requested) {
                    mask |= 1 << requested
                }
            }
            uaccess::write_all(arg, &[active() as u16, 0, mask])?;
        }
        VT_RELDISP => release(terminal, arg)?,
        VT_ACTIVATE => activate(number)?,
        VT_WAITACTIVE => {
            valid(number)?;
            head().wait(PollEvents::IN, None, Restart::Sys, || {
                (active() == number).then_some(())
            })?;
        }
        VT_DISALLOCATE => deallocate(number)?,
        VT_RESIZE | VT_RESIZEX => {
            let [rows, cols] = geometry(cmd, arg)?;
            let terminals = TERMINALS.lock().clone();
            for tty in terminals.iter().flatten() {
                super::font::resize(tty, rows, cols, None)?;
            }
        }
        VT_LOCKSWITCH | VT_UNLOCKSWITCH => {
            process::require(cred::Capability::SysTtyConfig)?;
            LOCKED.store(cmd == VT_LOCKSWITCH, Ordering::Release);
        }
        VT_GETHIFONTMASK => uaccess::write(arg, &0u16)?,
        VT_WAITEVENT => wait_event(arg)?,
        VT_SETACTIVATE => {
            let to = uaccess::read::<u32>(arg)?;
            valid(to)?;
            install(get(to)?.as_ref(), arg + 4)?;
            activate(to)?;
        }
        VT_GETCONSIZECSRPOS => {
            let result = {
                let state = terminal.state.lock();
                let cells = &state.screen.as_ref().unwrap().cells;
                let (column, row, _) = cells.cursor();
                [
                    cells.rows() as u16,
                    cells.cols() as u16,
                    row as u16,
                    column as u16,
                ]
            };
            uaccess::write_all(arg, &result)?;
        }
        _ => return Err(Errno::ENOTTY),
    }
    Ok(0)
}
