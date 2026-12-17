//! The numbered Linux consoles. Writers work on a terminal's cells. Only
//! the display worker sees pixels, from a snapshot taken between writes.
use super::{Line, News, State, Terminal, TerminalFile};
use crate::{
    device::{self, What},
    display::{self, Display},
    sched,
    sync::IrqSpinLock,
};
use abi::{Errno, OpenFlags, Winsize};
use alloc::{boxed::Box, format, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};
use screen::{Font, Renderer};
use tty::Tty;
use vfs::Dev;

const LAST: u32 = 63;
static ACTIVE: AtomicU32 = AtomicU32::new(1);
static TERMINALS: IrqSpinLock<Vec<Option<Arc<Terminal>>>> = IrqSpinLock::new(Vec::new());
static WORK: sched::WaitQueue = sched::WaitQueue::new();
static DIRTY: AtomicBool = AtomicBool::new(false);

/// The screen state protected by a terminal's line discipline lock.
pub(super) struct Screen {
    cells: screen::Terminal,
}

/// Register names without allocating any of their cell buffers.
pub(crate) fn start() {
    let Some(display) = display::get() else {
        return;
    };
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
    let mut terminals = TERMINALS.lock();
    let index = number as usize;
    if terminals.len() <= index {
        terminals.resize(index + 1, None);
    }
    Ok(terminals[index]
        .get_or_insert_with(|| create(display, number))
        .clone())
}

fn create(display: Display, number: u32) -> Arc<Terminal> {
    let font = Font::parse(screen::SMALL).unwrap();
    let cols = display.width / font.width();
    let rows = display.height / font.height();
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
    if number == active() && !DIRTY.swap(true, Ordering::AcqRel) {
        WORK.wake_one();
    }
}

fn draw(mut display: Display) {
    let mut cursor = super::console::screen_output().then(crate::log::subscribe);
    if cursor.is_some() {
        log_ready();
    }
    let mut renderer = Renderer::new(Font::parse(screen::SMALL).unwrap(), display.format);
    let mut frame = screen::Terminal::new(1, 1, 0);
    loop {
        WORK.wait_until(|| DIRTY.swap(false, Ordering::AcqRel).then_some(()));
        let Ok(terminal) = get(0) else { continue };
        {
            if let Some(cursor) = &mut cursor {
                drain_log(cursor, &terminal);
            }
            let state = terminal.state.lock();
            state.screen.as_ref().unwrap().cells.snapshot(&mut frame);
        }
        renderer.draw(&frame, &mut display);
        sched::sleep(Duration::from_nanos(16_666_667));
    }
}

/// The log interrupt only wakes the worker.
pub(crate) fn log_ready() {
    changed(active());
}

fn drain_log(cursor: &mut klog::Cursor, terminal: &Terminal) {
    let mut text = [0; klog::TEXT_MAX];
    // Limit each frame even if another CPU is filling the ring continuously.
    for _ in 0..128 {
        let Some(n) = crate::log::next(cursor, &mut text) else {
            return;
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
}

static SWITCHES: spin::Once<Arc<crate::poll::Head>> = spin::Once::new();

/// One opening of tty0/active. A read acknowledges the last switch.
pub(crate) struct Foreground(AtomicU32);

impl Foreground {
    /// Subscribe at the current console.
    pub(crate) fn open() -> Self {
        Self(AtomicU32::new(active()))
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
        let number = active();
        let text = format!("tty{number}\n");
        let bytes = text.as_bytes().get(offset as usize..).unwrap_or_default();
        let len = bytes.len().min(buf.len());
        buf[..len].copy_from_slice(&bytes[..len]);
        self.0.store(number, Ordering::Release);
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
        if active() == self.0.load(Ordering::Acquire) {
            ready
        } else {
            ready | Events::PRI | Events::ERR
        }
    }
}
