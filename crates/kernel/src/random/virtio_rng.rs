//! The virtio entropy device over PCI: buffers it fills with random bytes,
//! which go to the pool.

use alloc::{boxed::Box, sync::Arc, vec};

#[cfg(feature = "ktest")]
use core::sync::atomic::{AtomicU64, Ordering};

use random::wipe;
use spin::Once;
use virtio::Segment;

use super::{credit, mix, seeded};
use crate::{
    irq::{self, Handler},
    kprintln,
    pci::Function,
    percpu,
    sync::IrqSpinLock,
    virtio_pci::{self, bus_address, Queue, Transport},
};

const DEVICE_LEGACY: u16 = 0x1005;
const DEVICE_MODERN: u16 = 0x1044;

/// One buffer is enough: a seed and as much again.
const BUFFER: usize = 64;

/// The first device found.
static DEVICE: Once<Arc<Rng>> = Once::new();

struct Rng {
    queue: Once<IrqSpinLock<Requests>>,
}

struct Requests {
    queue: Queue,
    /// What the device writes, at one address for good.
    buffer: Box<[u8; BUFFER]>,
    /// Whether the device has the buffer.
    out: bool,
}

/// Whether `function` is a virtio entropy device.
pub fn matches(function: &Function) -> bool {
    function.vendor == virtio_pci::VENDOR
        && matches!(function.device, DEVICE_LEGACY | DEVICE_MODERN)
}

/// Brings up the device `function` and asks it for a first seed.
pub fn probe(function: Function) {
    let address = function.address;
    match setup(function) {
        Ok(device) => {
            DEVICE.call_once(|| device);
            refresh();
        }
        Err(err) => kprintln!("Epitaph virtio-rng {address}: {err}"),
    }
}

fn setup(function: Function) -> Result<Arc<Rng>, &'static str> {
    let transport = Transport::new(function)?;
    transport.negotiate(virtio_pci::F_VERSION_1)?;
    let device = Arc::new(Rng { queue: Once::new() });
    let handler: Handler = {
        let device = device.clone();
        Box::new(move || device.interrupt())
    };
    let targets = vec![(percpu::this().id, handler)];
    let messages = irq::allocate_msi(transport.function.requester_id(), targets)?;
    transport.function.enable_msix(&messages)?;
    let queue = transport.setup_queue(0, 1, 0, false)?;
    device.queue.call_once(|| {
        IrqSpinLock::new(Requests {
            queue,
            buffer: Box::new([0; BUFFER]),
            out: false,
        })
    });
    transport.driver_ok();
    Ok(device)
}

/// Asks the device, if there is one, for bytes that reach the pool when it
/// has them.
pub(crate) fn refresh() {
    if let Some(device) = DEVICE.get() {
        device.request();
    }
}

/// How often the device has answered.
#[cfg(feature = "ktest")]
pub(crate) fn answers() -> u64 {
    ANSWERS.load(Ordering::Relaxed)
}

#[cfg(feature = "ktest")]
static ANSWERS: AtomicU64 = AtomicU64::new(0);

impl Rng {
    fn request(&self) {
        let Some(requests) = self.queue.get() else {
            return;
        };
        let mut requests = requests.lock();
        if requests.out {
            return;
        }
        let buffer = Segment {
            addr: bus_address(requests.buffer.as_ptr()),
            len: BUFFER as u32,
            device_writes: true,
        };
        requests.out = requests.queue.ring.add(&[buffer]).is_some();
        requests.queue.kick();
    }

    fn interrupt(&self) {
        if let Some(bytes) = self.take() {
            #[cfg(feature = "ktest")]
            ANSWERS.fetch_add(1, Ordering::Relaxed);
            credit(8 * bytes);
            if !seeded() {
                self.request();
            }
        }
    }

    /// Mixes in what the device wrote, if it is done, and returns how many
    /// bytes that is.
    fn take(&self) -> Option<u32> {
        let mut requests = self.queue.get()?.lock();
        let (_, written) = requests.queue.ring.pop_used()?;
        requests.out = false;
        let written = (written as usize).min(BUFFER);
        let bytes = &mut requests.buffer[..written];
        // The device wrote them behind the compiler's back.
        core::hint::black_box(&mut *bytes);
        mix(bytes);
        wipe(bytes);
        Some(written as u32)
    }
}
