//! The virtio console, `/dev/hvc0`: the terminal that a hypervisor gives a
//! machine, whose host reads and types there. The first port of the first
//! device, which a device of more ports has as well.
//!
//! What the host sends stays in the device's buffers until the terminal has
//! room for it, so a long paste waits at the host. What it does not read
//! stays with the terminal, whose writers wait. Those on `/dev/console` and
//! the kernel's messages do so for [`PATIENCE`]: nobody may be there to read.
//!
//! With `console=hvc0` a thread shows the log there. A report of a kernel
//! that stops goes to the serial port alone.
//!
//! The terminal's state is locked before the port.

#[cfg(feature = "ktest")]
pub(crate) mod test;

use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use core::time::Duration;

use abi::{Errno, OpenFlags};
use spin::Once;
use tty::Tty;
use vfs::Dev;
use virtio::Segment;

use super::{console, Line, Terminal, TerminalFile, OUTPUT};
use crate::{
    dev::Node,
    device::{self, Device, What},
    irq::Handler,
    log,
    pci::Function,
    percpu, sched,
    sync::IrqSpinLock,
    time,
    virtio_pci::{self, bus_address, Queue, Transport},
};

/// `/dev/hvc0`
pub(crate) const DEV: Dev = Dev::new(229, 0);
pub(crate) const NAME: &str = "hvc0";
static NODE: Node = Node {
    name: NAME.as_bytes(),
    dev: DEV,
    perm: 0o600,
    class: "tty",
};

/// The device's queues of the first port.
const RECEIVE: u16 = 0;
const TRANSMIT: u16 = 1;

/// How many pages each queue has.
const PAGES: u16 = 4;
const PAGE: usize = 4096;

/// How long output on `/dev/console` waits for a host that reads nothing.
const PATIENCE: Duration = Duration::from_secs(1);

static TERMINAL: Once<Arc<Terminal>> = Once::new();

/// Aligned, so that it is in one piece for the device.
#[repr(align(4096))]
struct Page([u8; PAGE]);

/// A page that the device has or had.
struct Buffer {
    /// The chain that it is in the queue as.
    head: u16,
    page: Box<Page>,
}

/// The driver's end of the port.
pub(super) struct Host {
    port: IrqSpinLock<Port>,
}

struct Port {
    receive: Queue,
    transmit: Queue,
    /// Those that the device may write to, and may read.
    receiving: Vec<Buffer>,
    sending: Vec<Buffer>,
    /// What the terminal takes, with its length. More stays in the queue.
    received: Option<(Box<Page>, usize)>,
    /// How much of it the terminal has.
    taken: usize,
    free: Vec<Box<Page>>,
    /// The host has read something, which no writer was told yet.
    has_news: bool,
    /// The host has not read for longer than [`PATIENCE`].
    is_stuck: bool,
}

/// The page that a queue gives back, with how much the device wrote.
fn give_back(queue: &mut Queue, out: &mut Vec<Buffer>) -> Option<(Box<Page>, usize)> {
    loop {
        let (head, written) = queue.ring.pop_used()?;
        if let Some(at) = out.iter().position(|buffer| buffer.head == head) {
            return Some((out.swap_remove(at).page, written as usize));
        }
    }
}

impl Port {
    /// Starts the device, whose first queue has the first interrupt.
    fn new(transport: &Transport) -> Result<Port, &'static str> {
        let mut port = Port {
            receive: transport.setup_queue(RECEIVE, PAGES, 0, false)?,
            transmit: transport.setup_queue(TRANSMIT, PAGES, 0, false)?,
            receiving: Vec::new(),
            sending: Vec::new(),
            received: None,
            taken: 0,
            free: Vec::new(),
            has_news: false,
            is_stuck: false,
        };
        let page = || Box::new(Page([0; PAGE]));
        transport.driver_ok();
        for _ in 0..PAGES {
            port.offer(page());
            port.free.push(page());
        }
        Ok(port)
    }

    /// Lets the device write to `page`.
    fn offer(&mut self, page: Box<Page>) {
        let segment = Segment {
            addr: bus_address(&raw const *page),
            len: PAGE as u32,
            device_writes: true,
        };
        if let Some(head) = self.receive.ring.add(&[segment]) {
            self.receiving.push(Buffer { head, page });
            self.receive.kick();
        }
    }

    /// The next byte from the host.
    fn next(&mut self) -> Option<u8> {
        loop {
            if let Some((page, len)) = &self.received {
                if self.taken < *len {
                    self.taken += 1;
                    return Some(page.0[self.taken - 1]);
                }
            }
            if let Some((page, _)) = self.received.take() {
                self.offer(page);
            }
            let (page, written) = give_back(&mut self.receive, &mut self.receiving)?;
            // The device wrote it behind the compiler's back.
            self.received = Some((core::hint::black_box(page), written.min(PAGE)));
            self.taken = 0;
        }
    }

    /// Takes back what the host has read.
    fn reap(&mut self) {
        while let Some((page, _)) = give_back(&mut self.transmit, &mut self.sending) {
            self.free.push(page);
            self.has_news = true;
            self.is_stuck = false;
        }
    }

    /// Sends a page that `fill` writes to, and says how much of it. Returns
    /// that, which is 0 while the host has all pages.
    fn send(&mut self, fill: impl FnOnce(&mut [u8]) -> usize) -> usize {
        let Some(mut page) = self.free.pop() else {
            return 0;
        };
        let count = fill(&mut page.0);
        let segment = Segment {
            addr: bus_address(&raw const *page),
            len: count as u32,
            device_writes: false,
        };
        let head = match count {
            0 => None,
            _ => self.transmit.ring.add(&[segment]),
        };
        match head {
            Some(head) => {
                self.sending.push(Buffer { head, page });
                self.transmit.kick();
                count
            }
            None => {
                self.free.push(page);
                0
            }
        }
    }
}

/// The terminal whose other end `port` is.
fn terminal(port: Port) -> Arc<Terminal> {
    let host = Host {
        port: IrqSpinLock::new(port),
    };
    Arc::new(Terminal::new(DEV, Line::Host(Box::new(host)), Tty::new()))
}

impl Host {
    /// Takes what the terminal has for the host. Returns whether the host has
    /// read something, which its writers may wait for.
    pub(super) fn transmit(&self, tty: &mut Tty) -> bool {
        let mut port = self.port.lock();
        port.reap();
        while tty.pending_output() > 0 && port.send(|page| tty.transmit(page)) > 0 {}
        core::mem::take(&mut port.has_news)
    }

    pub(super) fn next(&self) -> Option<u8> {
        self.port.lock().next()
    }

    /// Whether the host has read all that it was sent.
    pub(super) fn has_read(&self) -> bool {
        let mut port = self.port.lock();
        port.reap();
        port.sending.is_empty()
    }

    /// When a call that is not to wait for a host that is not there gives
    /// up: at once if another one did, until the host reads again.
    pub(super) fn deadline(&self) -> time::Instant {
        match self.port.lock().is_stuck {
            true => time::now(),
            false => time::now() + PATIENCE,
        }
    }

    pub(super) fn gave_up(&self) {
        self.port.lock().is_stuck = true;
    }
}

/// Brings up the device `function` as the console, if it is the first.
pub(crate) fn probe(_: &Arc<Device>, function: Function) -> Result<(), &'static str> {
    if TERMINAL.get().is_some() {
        return Err("only the first console is used");
    }
    let transport = Transport::new(function)?;
    transport.negotiate(virtio_pci::F_VERSION_1)?;
    let handler: Handler = Box::new(|| {
        if let Some(terminal) = TERMINAL.get() {
            terminal.take_from_host();
        }
    });
    let targets = vec![(percpu::this().id, handler)];
    transport.function.interrupt(targets)?;
    let terminal = terminal(Port::new(&transport)?);
    let terminal = TERMINAL.call_once(|| terminal);
    // What came before the handler could find the terminal.
    terminal.take_from_host();
    device::add(None, NAME, What::Node(&NODE));
    if console::select_host() {
        let _ = sched::spawn(NAME, show_log);
    }
    Ok(())
}

pub(crate) fn get() -> Option<&'static Arc<Terminal>> {
    TERMINAL.get()
}

/// Opens `/dev/hvc0`, which a session leader gets as its own.
pub(crate) fn open(flags: OpenFlags) -> Result<TerminalFile, Errno> {
    TerminalFile::open(get().ok_or(Errno::ENODEV)?.clone(), flags, false)
}

/// The thread that sends the kernel's messages, from the first on.
fn show_log() {
    let Some(terminal) = get() else {
        return;
    };
    let Line::Host(host) = &terminal.line else {
        return;
    };
    let mut cursor = log::subscribe();
    let mut text = [0; klog::TEXT_MAX];
    loop {
        let count = log::wait(&mut cursor, &mut text);
        for line in text[..count].split(|&byte| byte == b'\n') {
            let mut left: Vec<u8> = [line, b"\r\n"].concat();
            while !left.is_empty() {
                let deadline = host.deadline();
                let sent = terminal.side.head.wait_kernel(OUTPUT, Some(deadline), || {
                    let mut port = host.port.lock();
                    port.reap();
                    let sent = port.send(|page| {
                        let count = left.len().min(page.len());
                        page[..count].copy_from_slice(&left[..count]);
                        count
                    });
                    (sent > 0).then_some(sent)
                });
                match sent {
                    Some(sent) => drop(left.drain(..sent)),
                    None => {
                        host.gave_up();
                        break;
                    }
                }
            }
        }
    }
}
