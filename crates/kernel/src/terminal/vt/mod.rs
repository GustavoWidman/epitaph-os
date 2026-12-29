//! The numbered Linux consoles. Writers work on a terminal's cells. Only
//! the display worker sees pixels, from a snapshot taken between writes.
mod command;
mod font;
/// Keyboard input and the global Linux key tables.
pub(crate) mod keyboard;
/// The consoles that go on under another kernel.
pub(crate) mod record;
/// Process-controlled foreground changes.
pub(super) mod switch;
/// Text, attributes and Unicode through the screen character devices.
pub(crate) mod vcs;
use super::{Line, News, State, Terminal, TerminalFile};
use crate::{
    device::{self, What},
    display::{self, Display},
    fs::{
        text::Text,
        written::{Arriving, Left, Written},
    },
    sched,
    sync::{IrqSpinLock, Mutex},
};
use abi::{Errno, OpenFlags, Winsize};
use alloc::{boxed::Box, format, sync::Arc, vec::Vec};
use command::*;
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

/// Register names without allocating any of their cell buffers. A machine
/// without a screen has them too. What is written there can be read back from
/// the screen devices, and nothing draws it.
pub(crate) fn start() {
    vcs::publish(0);
    vcs::publish(1);
    for number in 0..=LAST {
        device::add(None, format!("tty{number}"), What::Virtual(number));
    }
    let Some(display) = display::get() else {
        return;
    };
    if sched::spawn("display", move || draw(display)).is_err() {
        crate::log!(Error, "Epitaph cannot start display worker");
    }
}

/// Resolve tty0 at open time. The resulting descriptor stays on that tty.
pub(crate) fn open(number: u32, flags: OpenFlags) -> Result<TerminalFile, Errno> {
    let _allocation = ALLOCATION.lock();
    TerminalFile::open(allocate(number)?, flags, number == 0)
}

/// Count an opening of /dev/console before the terminal can be deallocated.
pub(super) fn open_console() -> Arc<Terminal> {
    let _allocation = ALLOCATION.lock();
    let tty = allocate(0).expect("no foreground console");
    tty.state.lock().ends.opened();
    tty
}

/// The foreground terminal number, starting at one.
pub(crate) fn active() -> u32 {
    ACTIVE.load(Ordering::Acquire)
}

/// Lazily allocate one terminal and publish its screen devices.
pub(crate) fn get(number: u32) -> Result<Arc<Terminal>, Errno> {
    let number = if number == 0 { active() } else { number };
    if let Some(Some(tty)) = TERMINALS.lock().get(number as usize) {
        return Ok(tty.clone());
    }
    let _allocation = ALLOCATION.lock();
    allocate(number)
}

// The caller holds ALLOCATION through publication and any open count change.
fn allocate(number: u32) -> Result<Arc<Terminal>, Errno> {
    let number = if number == 0 { active() } else { number };
    if number > LAST {
        return Err(Errno::ENXIO);
    }
    let index = number as usize;
    if let Some(Some(tty)) = TERMINALS.lock().get(index) {
        return Ok(tty.clone());
    }
    let tty = create(number);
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

/// The grid of a console without a screen, which is that of Linux's.
const NO_SCREEN: Winsize = Winsize {
    ws_col: 80,
    ws_row: 25,
    ws_xpixel: 0,
    ws_ypixel: 0,
};

/// How many lines a console keeps of those that have scrolled out of sight.
pub(crate) const HISTORY: usize = handover::parts::Screen::HISTORY;

fn create(number: u32) -> Arc<Terminal> {
    let left = record::take(number);
    let face = font::Face::left(left.as_ref()).unwrap_or_else(font::Face::builtin);
    let [columns, rows] = record::whole_size(&face);
    let mut screen = Box::new(Screen {
        cells: screen::Terminal::new(columns, rows, HISTORY),
        face,
        mode: switch::Mode::default(),
        graphics: false,
        keyboard: keymap::Keyboard::default(),
    });
    if let Some(left) = left {
        screen.go_on_as(left);
    }
    let mut tty = Tty::new();
    tty.set_window_size(match display::get() {
        Some(display) => Winsize {
            ws_xpixel: display.width as u16,
            ws_ypixel: display.height as u16,
            ..screen.window()
        },
        None => screen.window(),
    });
    let terminal = Terminal::new(Dev::new(4, number), Line::Virtual, tty);
    terminal.state.lock().screen = Some(screen);
    Arc::new(terminal)
}

/// Take output after OPOST. The echo of a reply also travels through OPOST.
/// What such an echo asks for gets no reply: a line that a program had its
/// replies edit could ask for ever, and the caller holds the lock.
pub(super) fn transmit(state: &mut State, news: &mut News) {
    let screen = state.screen.as_mut().unwrap();
    let mut chunk = [0; 1024];
    let mut unanswered = state.tty.pending_output();
    loop {
        let most = match unanswered {
            0 => chunk.len(),
            _ => unanswered.min(chunk.len()),
        };
        let count = state.tty.transmit(&mut chunk[..most]);
        if count == 0 {
            break;
        }
        screen.cells.write(&chunk[..count]);
        news.redraw = true;
        let replies = screen.cells.take_replies();
        if unanswered > 0 {
            unanswered -= count;
            for byte in replies {
                news.readers |= state.tty.receive(byte).wake_readers;
            }
        }
    }
}

/// Coalesce writes until the next frame, if there is a screen.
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
        // Without a picture to draw, only the wait for more sleeps.
        sched::reschedule_if_needed();
        WORK.wait_until(|| DIRTY.swap(false, Ordering::AcqRel).then_some(()));
        let Ok(terminal) = get(0) else { continue };
        if let Some(cursor) = cursor.as_mut().and_then(record::next_message) {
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
        let Some(count) = crate::log::next(cursor, &mut text) else {
            return record != 0;
        };
        let mut state = terminal.state.lock();
        let cells = &mut state.screen.as_mut().unwrap().cells;
        for line in text[..count].split(|&byte| byte == b'\n') {
            cells.write(line);
            cells.write(b"\r\n");
        }
        cells.take_replies();
    }
    log_ready();
    true
}

static SWITCHES: spin::Once<Arc<crate::poll::Head>> = spin::Once::new();

/// One opening of tty0/active. A fresh reading acknowledges the last switch.
pub(crate) struct Foreground {
    seen: AtomicU32,
    text: Text,
}

impl Foreground {
    /// Subscribe at the current console.
    pub(crate) fn open(cred: &vfs::Cred) -> Self {
        Self {
            seen: AtomicU32::new(switch::GENERATION.load(Ordering::Acquire)),
            text: Text::new(cred),
        }
    }

    /// One that somebody had open under the last kernel.
    pub(crate) fn go_on(arriving: Arriving<'_>) -> Self {
        let Arriving {
            left,
            unread,
            opener,
            namespaces: _,
            groups: _,
            net: _,
            takes_none: _,
        } = arriving;
        let last = switch::GENERATION.load(Ordering::Acquire);
        Self {
            seen: AtomicU32::new(last.wrapping_sub(left.has_news.into())),
            text: Text::arrived(opener, left, unread),
        }
    }

    fn has_news(&self) -> bool {
        switch::GENERATION.load(Ordering::Acquire) != self.seen.load(Ordering::Acquire)
    }
}

impl Written for Foreground {
    fn why_not_left(&self) -> Option<&'static str> {
        None
    }

    fn leave(&self) -> vfs::Result<Left> {
        Ok(Left {
            reading: self.text.leave()?,
            has_news: self.has_news(),
            ..Left::default()
        })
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
        self.text.read_at(offset, buf, || {
            let generation = switch::GENERATION.load(Ordering::Acquire);
            let number = active();
            self.seen.store(generation, Ordering::Release);
            Ok(format!("tty{number}\n").into_bytes())
        })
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
        match self.has_news() {
            true => ready | Events::PRI | Events::ERR,
            false => ready,
        }
    }
}

static BLANK: AtomicBool = AtomicBool::new(false);
static REDIRECT: AtomicU32 = AtomicU32::new(0);

/// Dispatch the Linux console requests after checking the controlling tty.
pub(super) fn ioctl(tty: &Arc<Terminal>, cmd: u32, arg: u64) -> vfs::Result<u64> {
    use crate::{process, uaccess};
    let permit =
        super::job::is_controlling(tty) || process::capable(cred::Capability::SysTtyConfig);
    let mutates = matches!(cmd,
        VT_SETMODE
        | VT_RELDISP..=VT_WAITACTIVE
        | VT_RESIZE..=VT_UNLOCKSWITCH
        | VT_SETACTIVATE
        | KIOCSOUND
        | KDMKTONE
        | KDSETLED
        | KDSETMODE
        | KDSKBMODE
        | KDSKBDIACR
        | KDSKBMETA
        | KDSKBLED
        | PIO_UNIMAP
        | PIO_UNIMAPCLR
        | PIO_FONTRESET
        | PIO_CMAP
        | KDSKBDIACRUC);
    if mutates && !permit {
        return Err(Errno::EPERM);
    }
    // What keys send and how they repeat is the same on every console, where
    // others log in.
    if matches!(cmd, KDSKBENT | KDSKBSENT | KDKBDREP) {
        process::require(cred::Capability::SysTtyConfig)?;
    }
    match cmd {
        VT_OPENQRY..=VT_SETACTIVATE | VT_GETCONSIZECSRPOS => return switch::ioctl(tty, cmd, arg),
        KIOCSOUND | KDMKTONE => {}
        KDSETMODE if arg <= 3 => {
            let _paint = PAINT.lock();
            tty.state.lock().screen.as_mut().unwrap().graphics = arg == 1;
            INVALID.store(true, Ordering::Release);
            changed(tty.dev.minor);
        }
        KDSETMODE => return Err(Errno::EINVAL),
        KDGETMODE => {
            let graphics = tty.state.lock().screen.as_ref().unwrap().graphics;
            uaccess::write(arg, &i32::from(graphics))?;
        }
        GIO_UNIMAP..=PIO_UNIMAPCLR | PIO_FONTRESET | GIO_CMAP..=KDFONTOP => {
            font::ioctl(tty, cmd, arg, permit)?
        }
        TIOCLINUX => return linux(tty, arg),
        _ => keyboard::ioctl(tty, cmd, arg)?,
    }
    Ok(0)
}

/// `TIOCLINUX`, for who has `tty` as controlling terminal or administers the
/// machine. It tells of the console in front, which others may use.
fn linux(tty: &Arc<Terminal>, arg: u64) -> vfs::Result<u64> {
    use crate::{process, uaccess};
    if !super::job::is_controlling(tty) {
        process::require(cred::Capability::SysAdmin)?;
    }
    let command = uaccess::read::<u8>(arg)?;
    match command {
        TIOCL_UNBLANKSCREEN | TIOCL_BLANKSCREEN => {
            BLANK.store(command == TIOCL_BLANKSCREEN, Ordering::Release);
            changed(active());
            switch::event(
                if command == TIOCL_BLANKSCREEN {
                    VT_EVENT_BLANK
                } else {
                    VT_EVENT_UNBLANK
                },
                active(),
                active(),
            );
        }
        TIOCL_GETSHIFTSTATE => uaccess::write(arg, &keyboard::modifiers())?,
        TIOCL_GETMOUSEREPORTING | TIOCL_GETBRACKETEDPASTE => {
            let report = {
                let terminal = get(0)?;
                let state = terminal.state.lock();
                let cells = &state.screen.as_ref().unwrap().cells;
                if command == TIOCL_GETMOUSEREPORTING {
                    cells.mouse
                } else {
                    cells.bracketed
                }
            };
            uaccess::write(arg, &u8::from(report))?;
        }
        // The firmware provides no VESA power controls. Validate its mode byte.
        TIOCL_SETVESABLANK => {
            let _ = uaccess::read::<u8>(arg + 1)?;
        }
        TIOCL_SETKMSGREDIRECT => {
            process::require(cred::Capability::SysAdmin)?;
            let number = uaccess::read::<u8>(arg + 1)? as u32;
            if number > LAST {
                return Err(Errno::EINVAL);
            }
            REDIRECT.store(number, Ordering::Release);
        }
        TIOCL_GETFGCONSOLE => return Ok(u64::from(active() - 1)),
        TIOCL_SCROLLCONSOLE => {
            let lines = uaccess::read::<i32>(arg + size_of::<i32>() as u64)?;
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
        TIOCL_BLANKEDSCREEN => {
            return Ok(if BLANK.load(Ordering::Acquire) {
                active().into()
            } else {
                0
            })
        }
        TIOCL_GETKMSGREDIRECT => return Ok(REDIRECT.load(Ordering::Acquire).into()),
        _ => return Err(Errno::EINVAL),
    }
    Ok(0)
}
