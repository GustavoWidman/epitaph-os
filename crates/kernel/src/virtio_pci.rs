//! The virtio 1.x PCI transport, modern interface only: the common,
//! notification and device configuration structures that vendor
//! capabilities point into BARs, feature negotiation, and split queues
//! whose areas live in frames the kernel allocates.

use alloc::boxed::Box;
#[cfg(feature = "ktest")]
use core::sync::atomic::{AtomicBool, Ordering};
use core::{ops::RangeInclusive, ptr::NonNull, time::Duration};

use virtio::{Layout, SplitQueue};

use crate::{
    block::Shutdown,
    device::{self, poll},
    mm::{frame, PhysAddr},
    mmio::Registers,
    pci::{Function, CAP_VENDOR},
};

pub const VENDOR: u16 = 0x1af4;
/// The device numbers of those that also speak the older interface, whose
/// type is their subsystem's number.
const TRANSITIONAL: RangeInclusive<u16> = 0x1000..=0x103f;
/// The others, whose type counts from the first.
const MODERN: RangeInclusive<u16> = 0x1040..=0x107f;

/// The types of virtio devices that the kernel has drivers for.
pub const NETWORK: u32 = 1;
pub const BLOCK: u32 = 2;
pub const CONSOLE: u32 = 3;
pub const ENTROPY: u32 = 4;
pub const SCSI: u32 = 8;

/// What type of virtio device `function` is, if it is one.
pub fn type_of(function: &Function) -> Option<u32> {
    let device = function.device;
    match function.vendor == VENDOR {
        true if TRANSITIONAL.contains(&device) => Some(function.subsystem.1.into()),
        true if MODERN.contains(&device) => Some((device - MODERN.start()).into()),
        _ => None,
    }
}

/// Feature bits every device has the same meaning for.
pub const F_INDIRECT_DESC: u64 = 1 << 28;
pub const F_EVENT_IDX: u64 = 1 << 29;
pub const F_VERSION_1: u64 = 1 << 32;
/// Tells the device a queue or the configuration has no interrupt.
pub const NO_VECTOR: u16 = 0xffff;

/// Has nobody ask a device why its interrupt pin is up.
#[cfg(feature = "ktest")]
pub static UNASKED: AtomicBool = AtomicBool::new(false);

const CFG_COMMON: u8 = 1;
const CFG_NOTIFY: u8 = 2;
const CFG_ISR: u8 = 3;
const CFG_DEVICE: u8 = 4;

/// What a device without vectors has to say when it raises its pin.
pub const ISR_QUEUE: u8 = 1 << 0;
pub const ISR_CONFIG: u8 = 1 << 1;

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const STATUS_FEATURES_OK: u8 = 8;

// The common configuration structure.
const DEVICE_FEATURE_SELECT: usize = 0x00;
const DEVICE_FEATURE: usize = 0x04;
const DRIVER_FEATURE_SELECT: usize = 0x08;
const DRIVER_FEATURE: usize = 0x0c;
const CONFIG_MSIX_VECTOR: usize = 0x10;
const NUM_QUEUES: usize = 0x12;
const DEVICE_STATUS: usize = 0x14;
const CONFIG_GENERATION: usize = 0x15;
const QUEUE_SELECT: usize = 0x16;
pub(crate) const QUEUE_SIZE: usize = 0x18;
const QUEUE_MSIX_VECTOR: usize = 0x1a;
const QUEUE_ENABLE: usize = 0x1c;
const QUEUE_NOTIFY_OFF: usize = 0x1e;
pub(crate) const QUEUE_DESC: usize = 0x20;
pub(crate) const QUEUE_DRIVER: usize = 0x28;
pub(crate) const QUEUE_DEVICE: usize = 0x30;
const COMMON_LEN: usize = 0x38;

/// How long a reset may take. One that was unplugged never says it is done.
const RESET_LIMIT: Duration = Duration::from_secs(5);

/// Resets the device, which then reaches none of its queues.
pub fn stop(function: &Function, _how: Shutdown) -> Result<(), &'static str> {
    // One with only the legacy interface has no driver.
    let Some((window, _)) = structure(function, CFG_COMMON) else {
        return Ok(());
    };
    if (window.len as usize) < COMMON_LEN {
        return Ok(());
    }
    let common = function.registers(window.bar, u64::from(window.offset), COMMON_LEN)?;
    common.write(DEVICE_STATUS, 0u8);
    match poll(RESET_LIMIT, || common.read::<u8>(DEVICE_STATUS) == 0) {
        true => Ok(()),
        false => Err("the device does not reset"),
    }
}

/// A device's register windows.
pub struct Transport {
    pub function: Function,
    common: Registers,
    notify: Registers,
    notify_multiplier: u32,
    device: Config,
    isr: Option<Registers>,
    reset_limit: Duration,
}

/// Where a vendor capability points: BAR, offset, length.
struct Window {
    bar: u8,
    offset: u32,
    len: u32,
}

/// Where the first capability for the structure `kind` points, and where the
/// capability is.
fn structure(function: &Function, kind: u8) -> Option<(Window, u16)> {
    let (_, cap) = function
        .capabilities()
        .into_iter()
        .find(|&(id, cap)| id == CAP_VENDOR && function.read8(cap + 3) == kind)?;
    let window = Window {
        bar: function.read8(cap + 4),
        offset: function.read32(cap + 8),
        len: function.read32(cap + 12),
    };
    Some((window, cap))
}

impl Transport {
    /// Maps the structures the modern capabilities point at; fails for a
    /// device that has only the legacy interface.
    pub fn new(function: Function) -> Result<Transport, &'static str> {
        let (common, _) =
            structure(&function, CFG_COMMON).ok_or("no virtio common configuration")?;
        let (notify, notify_cap) =
            structure(&function, CFG_NOTIFY).ok_or("no virtio notification structure")?;
        let (device, _) =
            structure(&function, CFG_DEVICE).ok_or("no virtio device configuration")?;
        let isr = structure(&function, CFG_ISR);
        let notify_multiplier = function.read32(notify_cap + 16);
        if (common.len as usize) < COMMON_LEN {
            return Err("a short virtio common configuration");
        }
        function.enable();
        let map = |window: &Window| {
            function.registers(window.bar, u64::from(window.offset), window.len as usize)
        };
        let transport = Transport {
            common: map(&common)?,
            notify: map(&notify)?,
            notify_multiplier,
            device: Config(map(&device)?),
            // Only a device that raises its pin has a use for it.
            isr: isr.and_then(|(isr, _)| map(&isr).ok()),
            reset_limit: RESET_LIMIT,
            function,
        };
        device::found(&transport.function, transport.read8(DEVICE_STATUS) != 0);
        Ok(transport)
    }

    /// A device that was unplugged, whose registers read as ones, for tests.
    #[cfg(feature = "ktest")]
    pub fn unplugged(function: Function) -> Option<Transport> {
        Some(Transport::simulated(crate::pci::nowhere()?, function))
    }

    /// A device that a test plays, with `registers` for all it has.
    #[cfg(feature = "ktest")]
    pub fn simulated(registers: Registers, function: Function) -> Transport {
        Transport {
            common: registers.clone(),
            notify: registers.clone(),
            notify_multiplier: 0,
            device: Config(registers),
            isr: None,
            reset_limit: Duration::from_millis(500),
            function,
        }
    }

    fn read8(&self, offset: usize) -> u8 {
        self.common.read(offset)
    }

    fn write8(&self, offset: usize, value: u8) {
        self.common.write(offset, value);
    }

    fn read16(&self, offset: usize) -> u16 {
        self.common.read(offset)
    }

    fn write16(&self, offset: usize, value: u16) {
        self.common.write(offset, value);
    }

    fn read32(&self, offset: usize) -> u32 {
        self.common.read(offset)
    }

    fn write32(&self, offset: usize, value: u32) {
        self.common.write(offset, value);
    }

    fn write64(&self, offset: usize, value: u64) {
        self.write32(offset, value as u32);
        self.write32(offset + 4, (value >> 32) as u32);
    }

    /// Resets the device, then offers it the features of `wanted` it has,
    /// which must include `VIRTIO_F_VERSION_1`. Returns the features both
    /// sides now use.
    pub fn negotiate(&self, wanted: u64) -> Result<u64, &'static str> {
        self.write8(DEVICE_STATUS, 0);
        if !poll(self.reset_limit, || self.read8(DEVICE_STATUS) == 0) {
            // It may still write to its queues and buffers, which the caller
            // gives to others.
            self.function.disable_bus_master();
            return Err("the device does not finish its reset");
        }
        self.write8(DEVICE_STATUS, STATUS_ACKNOWLEDGE);
        self.write8(DEVICE_STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
        let mut offered = 0u64;
        for half in 0..2 {
            self.write32(DEVICE_FEATURE_SELECT, half);
            offered |= u64::from(self.read32(DEVICE_FEATURE)) << (32 * half);
        }
        let accepted = offered & wanted;
        if accepted & F_VERSION_1 == 0 {
            return Err("the device does not offer VIRTIO_F_VERSION_1");
        }
        for half in 0..2 {
            self.write32(DRIVER_FEATURE_SELECT, half);
            self.write32(DRIVER_FEATURE, (accepted >> (32 * half)) as u32);
        }
        let status = STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK;
        self.write8(DEVICE_STATUS, status);
        if self.read8(DEVICE_STATUS) & STATUS_FEATURES_OK == 0 {
            return Err("the device refused the features");
        }
        self.write16(CONFIG_MSIX_VECTOR, NO_VECTOR);
        Ok(accepted)
    }

    /// Has `handler` run on the first CPU when the device raises its interrupt
    /// pin, with [`ISR_QUEUE`] and [`ISR_CONFIG`] for what it did that for.
    /// Such a device takes [`NO_VECTOR`] for everything.
    pub fn interrupt_by_pin(
        &self,
        device: &'static str,
        handler: impl Fn(u8) + Send + Sync + 'static,
    ) -> Result<(), &'static str> {
        let isr = self.isr.clone().ok_or("no virtio interrupt status")?;
        let ask = move || {
            #[cfg(feature = "ktest")]
            if UNASKED.load(Ordering::Relaxed) {
                return false;
            }
            // The device takes the pin down once it was asked.
            let why = isr.read::<u8>(0);
            if why != 0 {
                handler(why);
            }
            why != 0
        };
        self.function.interrupt_by_pin(device, Box::new(ask))
    }

    /// Has configuration changes interrupt through MSI-X entry `vector`.
    pub fn set_config_vector(&self, vector: u16) -> Result<(), &'static str> {
        self.write16(CONFIG_MSIX_VECTOR, vector);
        if self.read16(CONFIG_MSIX_VECTOR) != vector {
            return Err("the device refused the configuration's MSI-X vector");
        }
        Ok(())
    }

    pub fn queue_count(&self) -> u16 {
        self.read16(NUM_QUEUES)
    }

    /// Sets up queue `index` with at most `max_size` entries, interrupting
    /// through MSI-X entry `vector`, and enables it.
    pub fn setup_queue(
        &self,
        index: u16,
        max_size: u16,
        vector: u16,
        event_index: bool,
    ) -> Result<Queue, &'static str> {
        self.write16(QUEUE_SELECT, index);
        let offered = self.read16(QUEUE_SIZE);
        if offered == 0 {
            return Err("the device has no such queue");
        }
        // Split queue sizes need not be powers of two, but every device the
        // kernel meets offers one; halve down to fit `max_size`.
        let mut size = offered;
        while size > max_size {
            size /= 2;
        }
        self.write16(QUEUE_SIZE, size);
        let layout = Layout::new(size);
        let available = layout.descriptors;
        let used = (available + layout.available).next_multiple_of(Layout::ALIGN[2]);
        let bytes = used + layout.used;
        let order = bytes.div_ceil(4096).next_power_of_two().trailing_zeros() as usize;
        let memory = frame::alloc_zeroed_frames(order).ok_or("out of memory for a virtqueue")?;
        let base = memory.to_virt().as_u64();
        self.write64(QUEUE_DESC, memory.as_u64());
        self.write64(QUEUE_DRIVER, memory.as_u64() + available as u64);
        self.write64(QUEUE_DEVICE, memory.as_u64() + used as u64);
        self.write16(QUEUE_MSIX_VECTOR, vector);
        if self.read16(QUEUE_MSIX_VECTOR) != vector {
            frame::free_frames(memory, order);
            return Err("the device refused a queue's MSI-X vector");
        }
        let notify_off =
            usize::from(self.read16(QUEUE_NOTIFY_OFF)) * self.notify_multiplier as usize;
        let doorbell = self.notify.window(notify_off, size_of::<u16>());
        let doorbell = doorbell.inspect_err(|_| frame::free_frames(memory, order))?;
        let at = |offset: usize| NonNull::new((base as usize + offset) as *mut u8).unwrap();
        // SAFETY: the areas lie in frames this queue owns for good, sized
        // and aligned as the layout says.
        let ring =
            unsafe { SplitQueue::new(size, at(0).cast(), at(available), at(used), event_index) };
        self.write16(QUEUE_ENABLE, 1);
        Ok(Queue {
            ring,
            index,
            memory: (memory, order),
            doorbell,
        })
    }

    /// Tells the device the driver is ready: queues set up, it may start.
    pub fn driver_ok(&self) {
        let status = self.read8(DEVICE_STATUS);
        self.write8(DEVICE_STATUS, status | STATUS_DRIVER_OK);
    }

    /// Reads device configuration fields as one consistent snapshot,
    /// retrying while the device changes them. `read` gets a reader that
    /// takes each field at its natural width.
    pub fn config<T>(&self, read: impl Fn(&Config) -> T) -> T {
        loop {
            let before = self.read8(CONFIG_GENERATION);
            let value = read(&self.device);
            if self.read8(CONFIG_GENERATION) == before {
                return value;
            }
        }
    }
}

/// The device configuration structure, read a field at a time.
pub struct Config(Registers);

impl Config {
    pub fn u8(&self, offset: usize) -> u8 {
        self.0.read(offset)
    }

    pub fn u16(&self, offset: usize) -> u16 {
        self.0.read(offset)
    }

    pub fn u32(&self, offset: usize) -> u32 {
        self.0.read(offset)
    }

    pub fn u64(&self, offset: usize) -> u64 {
        u64::from(self.u32(offset)) | u64::from(self.u32(offset + 4)) << 32
    }
}

/// One virtqueue of a device: the ring and its doorbell.
pub struct Queue {
    pub ring: SplitQueue,
    pub index: u16,
    /// The frames of its areas, and their order.
    memory: (PhysAddr, usize),
    doorbell: Registers,
}

impl Queue {
    /// Frees the queue's memory.
    ///
    /// # Safety
    ///
    /// The device was reset after the queue was set up.
    pub unsafe fn free(self) {
        let (memory, order) = self.memory;
        frame::free_frames(memory, order);
    }

    /// Publishes what was added and rings the doorbell if the device asked
    /// to be told.
    pub fn kick(&mut self) {
        if self.ring.publish() {
            self.doorbell.write(0, self.index);
        }
    }
}

/// The bus address of a buffer in the direct map, which is its physical
/// address: the machines the kernel runs on have no IOMMU in the way. One of
/// more than a page may be in pieces, see [`crate::mm::physical_runs`].
pub fn bus_address<T>(pointer: *const T) -> u64 {
    PhysAddr::from_direct(pointer as u64).as_u64()
}
