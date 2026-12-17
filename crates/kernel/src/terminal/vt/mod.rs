//! The numbered Linux consoles. Writers work on a terminal's cells. Only
//! the display worker sees pixels, from a snapshot taken between writes.
mod font;
pub(crate) mod keyboard;
pub(super) mod switch;
pub(crate) mod vcs;
use super::{Line, News, State, Terminal, TerminalFile};
use crate::{
    device::{self, What},
    display::{self, Display},
    sched,
    sync::{IrqSpinLock, Mutex},
};
use abi::{Errno, OpenFlags, Winsize};
use alloc::{boxed::Box, format, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};
use screen::Renderer;
use tty::Tty;
use vfs::Dev;

const LAST: u32 = 63;
static ACTIVE: AtomicU32 = AtomicU32::new(1);
static TERMINALS: IrqSpinLock<Vec<Option<Arc<Terminal>>>> = IrqSpinLock::new(Vec::new());
// Serialize creation with removal of the matching screen dump nodes.
static ALLOCATION: Mutex<()> = Mutex::new(());
// Entering graphics mode waits for the last text frame to finish.
static PAINT: Mutex<()> = Mutex::new(());
static INVALID: AtomicBool = AtomicBool::new(false);
static WORK: sched::WaitQueue = sched::WaitQueue::new();
static DIRTY: AtomicBool = AtomicBool::new(false);

/// The screen state protected by a terminal's line discipline lock.
pub(super) struct Screen {
    cells: screen::Terminal,
    face: Arc<font::Face>,
    mode: switch::Mode,
    graphics: bool,
    keyboard: keymap::Keyboard,
}

/// Register names without allocating any of their cell buffers.
pub(crate) fn start() {
    let Some(display) = display::get() else {
        return;
    };
    vcs::publish(0);
    vcs::publish(1);
    for n in 0..=LAST {
        device::add(None, format!("tty{n}"), What::Virtual(n));
    }
    if sched::spawn("display", move || draw(display)).is_err() {
        crate::log!(Error, "Epitaph cannot start display worker");
    }
}

/// Resolve tty0 at open time. The resulting descriptor stays on that tty.
pub(crate) fn open(number: u32, flags: OpenFlags) -> Result<TerminalFile, Errno> {
    TerminalFile::open(get(number)?, flags, number == 0)
}

pub(crate) fn active() -> u32 {
    ACTIVE.load(Ordering::Acquire)
}

pub(super) fn get(number: u32) -> Result<Arc<Terminal>, Errno> {
    let display = display::get().ok_or(Errno::ENODEV)?;
    let number = if number == 0 { active() } else { number };
    if number > LAST {
        return Err(Errno::ENXIO);
    }
    let index = number as usize;
    if let Some(Some(tty)) = TERMINALS.lock().get(index) {
        return Ok(tty.clone());
    }
    let _allocation = ALLOCATION.lock();
    if let Some(Some(tty)) = TERMINALS.lock().get(index) {
        return Ok(tty.clone());
    }
    let tty = create(display, number);
    let mut terminals = TERMINALS.lock();
    if terminals.len() <= index {
        terminals.resize(index + 1, None);
    }
    terminals[index] = Some(tty.clone());
    drop(terminals);
    if number != 1 {
        vcs::publish(number);
    }
    Ok(tty)
}

fn create(display: Display, number: u32) -> Arc<Terminal> {
    let face = font::Face::builtin();
    let cols = display.width / face.width;
    let rows = display.height / face.height;
    let mut tty = Tty::new();
    tty.set_window_size(Winsize {
        ws_col: cols as u16,
        ws_row: rows as u16,
        ws_xpixel: display.width as u16,
        ws_ypixel: display.height as u16,
    });
    let terminal = Terminal::new(Dev::new(4, number), Line::Virtual, tty);
    terminal.state.lock().screen = Some(Box::new(Screen {
        cells: screen::Terminal::new(cols, rows, 256),
        face,
        mode: switch::Mode::default(),
        graphics: false,
        keyboard: keymap::Keyboard::default(),
    }));
    Arc::new(terminal)
}

/// Take output after OPOST. The echo of a reply also travels through OPOST.
pub(super) fn transmit(state: &mut State, news: &mut News) {
    let screen = state.screen.as_mut().unwrap();
    let mut chunk = [0; 1024];
    loop {
        let n = state.tty.transmit(&mut chunk);
        if n == 0 {
            break;
        }
        screen.cells.write(&chunk[..n]);
        news.redraw = true;
        for byte in screen.cells.take_replies() {
            news.readers |= state.tty.receive(byte).wake_readers;
        }
    }
}

/// Coalesce writes until the next frame.
pub(super) fn changed(number: u32) {
    vcs::update(number);
    if number != active() {
        return;
    }
    vcs::update(0);
    log_ready();
}

/// The log interrupt only wakes the worker.
pub(crate) fn log_ready() {
    if !DIRTY.swap(true, Ordering::AcqRel) {
        WORK.wake_one();
    }
}

fn draw(mut display: Display) {
    let mut cursor = super::console::screen_output().then(crate::log::subscribe);
    if cursor.is_some() {
        log_ready();
    }
    let mut face = font::Face::builtin();
    let mut renderer = Renderer::new(face.font(), display.format);
    let mut frame = screen::Terminal::new(1, 1, 0);
    loop {
        WORK.wait_until(|| DIRTY.swap(false, Ordering::AcqRel).then_some(()));
        let Ok(terminal) = get(0) else { continue };
        if let Some(cursor) = &mut cursor {
            let destination =
                get(REDIRECT.load(Ordering::Acquire)).unwrap_or_else(|_| terminal.clone());
            if drain_log(cursor, &destination) {
                vcs::update(destination.dev.minor);
                if destination.dev.minor == active() {
                    vcs::update(0);
                }
            }
        }
        let paint = PAINT.lock();
        if terminal.dev.minor != active() {
            continue;
        }
        if INVALID.swap(false, Ordering::Acquire) {
            renderer.invalidate();
        }
        let next = {
            let state = terminal.state.lock();
            let screen = state.screen.as_ref().unwrap();
            if screen.graphics {
                renderer.invalidate();
                continue;
            }
            screen.cells.snapshot(&mut frame);
            screen.face.clone()
        };
        if !Arc::ptr_eq(&face, &next) {
            drop(renderer);
            face = next;
            renderer = Renderer::new(face.font(), display.format);
        }
        if BLANK.load(Ordering::Acquire) {
            frame.write(b"\x1b[0m\x1b[2J\x1b[?25l");
        }
        renderer.draw(&frame, &mut display);
        drop(paint);
        drop(terminal);
        sched::sleep(Duration::from_nanos(16_666_667));
    }
}

fn drain_log(cursor: &mut klog::Cursor, terminal: &Terminal) -> bool {
    let mut text = [0; klog::TEXT_MAX];
    // Limit each frame even if another CPU is filling the ring continuously.
    for record in 0..128 {
        let Some(n) = crate::log::next(cursor, &mut text) else {
            return record != 0;
        };
        let mut state = terminal.state.lock();
        let cells = &mut state.screen.as_mut().unwrap().cells;
        for line in text[..n].split(|&byte| byte == b'\n') {
            cells.write(line);
            cells.write(b"\r\n");
        }
        cells.take_replies();
    }
    log_ready();
    true
}

static SWITCHES: spin::Once<Arc<crate::poll::Head>> = spin::Once::new();

/// One opening of tty0/active. A read acknowledges the last switch.
pub(crate) struct Foreground(AtomicU32);

impl Foreground {
    /// Subscribe at the current console.
    pub(crate) fn open() -> Self {
        Self(AtomicU32::new(switch::GENERATION.load(Ordering::Acquire)))
    }
}

impl vfs::FileOps for Foreground {
    fn size(&self) -> Option<u64> {
        Some(4096)
    }

    fn read(&self, _: &vfs::OpenFile, buf: &mut [u8]) -> vfs::Result<usize> {
        self.read_at(0, buf)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> vfs::Result<usize> {
        let generation = switch::GENERATION.load(Ordering::Acquire);
        let number = active();
        let text = format!("tty{number}\n");
        let bytes = text.as_bytes().get(offset as usize..).unwrap_or_default();
        let len = bytes.len().min(buf.len());
        buf[..len].copy_from_slice(&bytes[..len]);
        self.0.store(generation, Ordering::Release);
        Ok(len)
    }

    fn write(&self, _: &vfs::OpenFile, _: &[u8]) -> vfs::Result<usize> {
        Err(Errno::EIO)
    }

    fn poll_head(&self) -> Option<Arc<dyn vfs::PollHead>> {
        Some(
            SWITCHES
                .call_once(|| Arc::new(crate::poll::Head::new()))
                .clone(),
        )
    }

    fn poll(&self, _: &vfs::OpenFile) -> vfs::PollEvents {
        use vfs::PollEvents as Events;
        let ready = Events::IN | Events::OUT | Events::RDNORM | Events::WRNORM;
        if switch::GENERATION.load(Ordering::Acquire) == self.0.load(Ordering::Acquire) {
            ready
        } else {
            ready | Events::PRI | Events::ERR
        }
    }
}

static BLANK: AtomicBool = AtomicBool::new(false);
static REDIRECT: AtomicU32 = AtomicU32::new(0);

pub(super) fn ioctl(tty: &Arc<Terminal>, cmd: u32, arg: u64) -> vfs::Result<u64> {
    use crate::{process, uaccess};
    let permit =
        super::job::is_controlling(tty) || process::capable(cred::Capability::SysTtyConfig);
    let mutates = matches!(cmd,
        0x5602
        | 0x5605..=0x5607
        | 0x5609..=0x560c
        | 0x560f
        | 0x4b2f
        | 0x4b30
        | 0x4b32
        | 0x4b3a
        | 0x4b45
        | 0x4b47
        | 0x4b49
        | 0x4b4b
        | 0x4b52
        | 0x4b63
        | 0x4b65
        | 0x4b67
        | 0x4b68
        | 0x4b6d
        | 0x4b71
        | 0x4bfb);
    if mutates && !permit {
        return Err(Errno::EPERM);
    }
    match cmd {
        0x5600..=0x560f | 0x80085610 => return switch::ioctl(tty, cmd, arg),
        0x4b2f | 0x4b30 => {}
        0x4b3a if arg <= 3 => {
            let _paint = PAINT.lock();
            tty.state.lock().screen.as_mut().unwrap().graphics = arg == 1;
            INVALID.store(true, Ordering::Release);
            changed(tty.dev.minor);
        }
        0x4b3a => return Err(Errno::EINVAL),
        0x4b3b => {
            let graphics = tty.state.lock().screen.as_ref().unwrap().graphics;
            uaccess::write(arg, &i32::from(graphics))?;
        }
        0x4b66..=0x4b68 | 0x4b6d | 0x4b70..=0x4b72 => font::ioctl(tty, cmd, arg, permit)?,
        0x541c => return linux(arg, permit),
        _ => keyboard::ioctl(tty, cmd, arg)?,
    }
    Ok(0)
}

fn linux(arg: u64, permit: bool) -> vfs::Result<u64> {
    use crate::uaccess;
    let command = uaccess::read::<u8>(arg)?;
    match command {
        4 | 14 if permit => {
            BLANK.store(command == 14, Ordering::Release);
            changed(active());
            switch::event(if command == 14 { 2 } else { 4 }, active(), active());
        }
        6 => uaccess::write(arg, &keyboard::modifiers())?,
        7 | 18 => {
            let report = {
                let terminal = get(0)?;
                let state = terminal.state.lock();
                let cells = &state.screen.as_ref().unwrap().cells;
                if command == 7 {
                    cells.mouse
                } else {
                    cells.bracketed
                }
            };
            uaccess::write(arg, &u8::from(report))?;
        }
        10 if permit => {}
        11 => {
            crate::process::require(cred::Capability::SysAdmin)?;
            let number = uaccess::read::<u8>(arg + 1)? as u32;
            if number > LAST {
                return Err(Errno::EINVAL);
            }
            REDIRECT.store(number, Ordering::Release);
        }
        12 => return Ok(u64::from(active() - 1)),
        13 if permit => {
            let lines = uaccess::read::<i32>(arg + 4)?;
            get(0)?
                .state
                .lock()
                .screen
                .as_mut()
                .unwrap()
                .cells
                .scroll(lines);
            changed(active());
        }
        15 => {
            return Ok(if BLANK.load(Ordering::Acquire) {
                active().into()
            } else {
                0
            })
        }
        17 => return Ok(REDIRECT.load(Ordering::Acquire).into()),
        4 | 10 | 13 | 14 => return Err(Errno::EPERM),
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}
