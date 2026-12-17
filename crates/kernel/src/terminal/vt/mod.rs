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

fn active() -> u32 {
    ACTIVE.load(Ordering::Acquire)
}

fn get(number: u32) -> Result<Arc<Terminal>, Errno> {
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
    let mut renderer = Renderer::new(Font::parse(screen::SMALL).unwrap(), display.format);
    let mut frame = screen::Terminal::new(1, 1, 0);
    loop {
        WORK.wait_until(|| DIRTY.swap(false, Ordering::AcqRel).then_some(()));
        let Ok(terminal) = get(0) else { continue };
        {
            let state = terminal.state.lock();
            state.screen.as_ref().unwrap().cells.snapshot(&mut frame);
        }
        renderer.draw(&frame, &mut display);
        sched::sleep(Duration::from_nanos(16_666_667));
    }
}
