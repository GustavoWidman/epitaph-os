//! Linux screen dumps. The unnumbered devices follow the foreground and
//! its scrollback, the numbered devices show the live page of that tty.
use super::{changed, get, Terminal, TERMINALS};
use crate::{
    device::{self, What},
    poll::Head,
};
use abi::Errno;
use alloc::{format, sync::Arc};
use core::sync::atomic::{AtomicU64, Ordering};
use screen::Terminal as Cells;
use spin::Once;
use vfs::{FileOps, OpenFile, PollEvents, PollHead, Result};

struct Watch {
    changes: AtomicU64,
    head: Arc<Head>,
}

static WATCHES: [Once<Watch>; 64] = [const { Once::new() }; 64];

fn watch(number: u32) -> &'static Watch {
    WATCHES[number as usize].call_once(|| Watch {
        changes: AtomicU64::new(1),
        head: Arc::new(Head::new()),
    })
}

/// Notify pollers of a change to this console.
pub(super) fn update(number: u32) {
    if let Some(watch) = WATCHES[number as usize].get() {
        watch.changes.fetch_add(1, Ordering::Release);
        watch.head.notify(PollEvents::PRI | PollEvents::ERR);
    }
}

/// Create the three views of a terminal.
pub(super) fn publish(number: u32) {
    for (kind, name) in [(0, "vcs"), (64, "vcsu"), (128, "vcsa")] {
        let path = if number == 0 {
            name.into()
        } else {
            format!("{name}{number}")
        };
        device::add(None, path, What::Vcs(kind + number));
    }
}

/// Remove the views of deallocated terminals.
pub(super) fn withdraw(numbers: &[u32]) {
    if numbers.is_empty() {
        return;
    }
    for device in device::all().iter() {
        if let What::Vcs(minor) = device.what {
            if numbers.contains(&(minor & 63)) {
                device::remove(device);
            }
        }
    }
    for &number in numbers {
        update(number)
    }
}

#[derive(PartialEq)]
enum Format {
    Text,
    Unicode,
    Attributes,
}

impl Format {
    fn size(&self, cells: &Cells) -> usize {
        let count = cells.rows() * cells.cols();
        match self {
            Self::Text => count,
            Self::Unicode => 4 * count,
            Self::Attributes => 4 + 2 * count,
        }
    }
}

struct Dump {
    number: u32,
    format: Format,
    // Linux starts each subscription with an unread update, even if the
    // program read the device before its first poll.
    seen: Once<AtomicU64>,
}

impl Dump {
    fn terminal(&self) -> Result<Arc<Terminal>> {
        if self.number <= 1 {
            return get(self.number);
        }
        TERMINALS
            .lock()
            .get(self.number as usize)
            .cloned()
            .flatten()
            .ok_or(Errno::ENXIO)
    }
}

/// Resolve a screen device. Only the initial console exists before a tty open.
pub(crate) fn open(minor: u32) -> Result<Arc<dyn FileOps>> {
    let format = match minor / 64 {
        0 => Format::Text,
        1 => Format::Unicode,
        2 => Format::Attributes,
        _ => return Err(Errno::ENXIO),
    };
    let dump = Dump {
        number: minor & 63,
        format,
        seen: Once::new(),
    };
    dump.terminal()?;
    Ok(Arc::new(dump))
}

impl FileOps for Dump {
    fn size(&self) -> Option<u64> {
        let Ok(tty) = self.terminal() else {
            return Some(0);
        };
        let state = tty.state.lock();
        Some(self.format.size(&state.screen.as_ref().unwrap().cells) as u64)
    }

    fn read(&self, _: &OpenFile, buf: &mut [u8]) -> Result<usize> {
        self.read_at(0, buf)
    }

    fn write(&self, _: &OpenFile, buf: &[u8]) -> Result<usize> {
        self.write_at(0, buf)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize> {
        if self.format == Format::Unicode
            && (!offset.is_multiple_of(4) || !buf.len().is_multiple_of(4))
        {
            return Err(Errno::EINVAL);
        }
        let seen = self
            .seen
            .get()
            .map(|last| (last, watch(self.number).changes.load(Ordering::Acquire)));
        let tty = self.terminal()?;
        let state = tty.state.lock();
        let cells = &state.screen.as_ref().unwrap().cells;
        let len = buf
            .len()
            .min(self.format.size(cells).saturating_sub(offset as usize));
        let (column, row, _) = cells.cursor();
        let header = [
            cells.rows() as u8,
            cells.cols() as u8,
            column as u8,
            row as u8,
        ];
        let cell = |index: usize| cells.dump_cell(index, self.number == 0);
        for (index, out) in buf[..len].iter_mut().enumerate() {
            let at = offset as usize + index;
            *out = match self.format {
                Format::Text => cell(at).ch as u8,
                Format::Unicode => (cell(at / 4).ch as u32).to_ne_bytes()[at % 4],
                Format::Attributes if at < 4 => header[at],
                Format::Attributes if at.is_multiple_of(2) => cell((at - 4) / 2).ch as u8,
                Format::Attributes => cell((at - 4) / 2).attribute(),
            };
        }
        if let Some((last, generation)) = seen {
            last.store(generation, Ordering::Release);
        }
        Ok(len)
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> Result<usize> {
        if self.format == Format::Unicode {
            return Err(Errno::EOPNOTSUPP);
        }
        let tty = self.terminal()?;
        let mut state = tty.state.lock();
        let cells = &mut state.screen.as_mut().unwrap().cells;
        let len = buf
            .len()
            .min(self.format.size(cells).saturating_sub(offset as usize));
        let (mut column, mut row, _) = cells.cursor();
        for (index, &byte) in buf[..len].iter().enumerate() {
            let at = offset as usize + index;
            if self.format == Format::Text {
                cells.write_cell(at, byte, false);
            } else {
                match at {
                    0 | 1 => {}
                    2 => column = byte as usize,
                    3 => row = byte as usize,
                    _ => cells.write_cell((at - 4) / 2, byte, at % 2 == 1),
                }
            }
        }
        if self.number != 0 && self.format == Format::Attributes && offset < 4 {
            cells.position(column, row);
        }
        drop(state);
        changed(tty.dev.minor);
        Ok(len)
    }

    fn poll_head(&self) -> Option<Arc<dyn PollHead>> {
        Some(watch(self.number).head.clone())
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        let ready = PollEvents::IN | PollEvents::OUT | PollEvents::RDNORM | PollEvents::WRNORM;
        if self.terminal().is_err() {
            return ready | PollEvents::HUP | PollEvents::ERR;
        }
        let last = self.seen.call_once(|| AtomicU64::new(0));
        if watch(self.number).changes.load(Ordering::Acquire) != last.load(Ordering::Acquire) {
            ready | PollEvents::PRI
        } else {
            ready
        }
    }
}
