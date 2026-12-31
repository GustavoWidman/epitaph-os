//! A virtual machine: its memory, its clock and which CPUs it has.

use alloc::{sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use ::kvm::{apic::Message, slots::Slot};
use abi::{kvm::*, Pod};
use spin::Once;
use vfs::{Errno, FileOps, OpenFile, PollEvents, Result};

use super::{controllers::Controllers, device, runner::Runner};
use crate::{
    dev,
    mm::nested::Memory,
    process::{self, Mm},
    sync::Mutex,
    time, uaccess,
};

pub(super) const MOST_CPUS: usize = 64;
/// As many numbers as an interrupt controller of old has for them. With some
/// ways to say which cores belong together not all are used.
pub(super) const CPU_IDS: usize = 256;

/// How many there are.
static COUNT: AtomicUsize = AtomicUsize::new(0);

/// How many machines there are, for whoever wants to end this kernel.
pub(crate) fn count() -> usize {
    COUNT.load(Ordering::Relaxed)
}

pub(crate) struct Machine {
    pub(super) memory: Memory,
    /// The numbers of the CPUs, which it has until it goes.
    cpus: Mutex<Vec<u8>>,
    /// Those of its CPUs, if its owner does not have them.
    pub(super) controllers: Once<Arc<Controllers>>,
    /// What its clock is ahead of [`time::since_boot`], in nanoseconds.
    clock_offset: AtomicU64,
}

impl Machine {
    /// One of the program with `mm`.
    pub fn new(mm: &Mm) -> Result<Machine> {
        let root = mm.with(|space| space.root().clone());
        let memory = Memory::new(&root)?;
        COUNT.fetch_add(1, Ordering::Relaxed);
        Ok(Machine {
            memory,
            cpus: Mutex::new(Vec::new()),
            controllers: Once::new(),
            clock_offset: AtomicU64::new(time::since_boot().wrapping_neg()),
        })
    }

    /// The memory of the caller, which has to be the program that made the
    /// machine. Any other has something else at the addresses.
    pub(super) fn owner(&self) -> Result<Arc<Mm>> {
        let mm = process::current().thread().mm();
        match self.memory.is_of(&mm) {
            true => Ok(mm),
            false => Err(Errno::EIO),
        }
    }

    fn set_memory(&self, region: &MemoryRegion) -> Result<()> {
        if region.flags & !KVM_MEM_READONLY != 0 {
            return Err(Errno::EINVAL);
        }
        self.memory.set_slot(Slot {
            number: region.slot,
            guest: region.guest_phys_addr,
            owner: region.userspace_addr,
            size: region.memory_size,
            is_read_only: region.flags & KVM_MEM_READONLY != 0,
            is_logged: false,
        })
    }

    fn add_cpu(self: &Arc<Self>, id: u64) -> Result<u64> {
        let id = u8::try_from(id).map_err(|_| Errno::EINVAL)?;
        let mut cpus = self.cpus.lock();
        if cpus.contains(&id) {
            return Err(Errno::EEXIST);
        }
        if cpus.len() == MOST_CPUS {
            return Err(Errno::EINVAL);
        }
        crate::mm::asked::grow(&mut cpus, 1)?;
        let runner = Arc::new(Runner::new(self, id)?);
        let descriptor = device::install(runner.clone())?;
        if let (Some(controllers), Some(local)) = (self.controllers.get(), runner.local()) {
            controllers.add(cpus.len(), local);
        }
        cpus.push(id);
        Ok(descriptor)
    }

    fn enable(&self, given: &EnableCap) -> Result<()> {
        if given.cap as u64 != KVM_CAP_SPLIT_IRQCHIP || given.flags != 0 {
            return Err(Errno::EINVAL);
        }
        let cpus = self.cpus.lock();
        if !cpus.is_empty() || self.controllers.get().is_some() {
            return Err(Errno::EEXIST);
        }
        let controllers = Controllers::new(given.args[0])?;
        self.controllers.call_once(|| controllers);
        Ok(())
    }

    fn send(&self, given: &Msi) -> Result<u64> {
        let controllers = self.controllers.get().ok_or(Errno::EINVAL)?;
        if given.flags != 0 {
            return Err(Errno::EINVAL);
        }
        let address = u64::from(given.address_hi) << 32 | u64::from(given.address_lo);
        let message = Message::of_device(address, given.data);
        Ok(message
            .is_some_and(|message| controllers.send(&message, None))
            .into())
    }
}

impl Drop for Machine {
    fn drop(&mut self) {
        if let Some(controllers) = self.controllers.get() {
            controllers.stop();
        }
        COUNT.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) struct File(pub Arc<Machine>);

impl FileOps for File {
    fn read(&self, _: &OpenFile, _: &mut [u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _: &OpenFile, _: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        dev::mem::ALWAYS_READY
    }

    fn name(&self) -> Vec<u8> {
        b"anon_inode:kvm-vm".to_vec()
    }

    fn ioctl(&self, _: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        let machine = &self.0;
        machine.owner()?;
        match cmd {
            KVM_CHECK_EXTENSION => return Ok(device::extension(arg)),
            KVM_CREATE_VCPU => return machine.add_cpu(arg),
            KVM_SET_USER_MEMORY_REGION => machine.set_memory(&uaccess::read(arg)?)?,
            // Only CPUs that run no code of 16 bits need pages for that.
            KVM_SET_TSS_ADDR | KVM_SET_IDENTITY_MAP_ADDR => {}
            KVM_ENABLE_CAP => machine.enable(&uaccess::read(arg)?)?,
            KVM_SIGNAL_MSI => return machine.send(&uaccess::read(arg)?),
            KVM_IRQ_LINE => {
                let controllers = machine.controllers.get().ok_or(Errno::ENXIO)?;
                let line: IrqLevel = uaccess::read(arg)?;
                // The controller that has lines is the owner's. What it sends
                // is over at once.
                if line.level != 0 {
                    controllers.raise(line.irq);
                }
            }
            KVM_SET_GSI_ROUTING => {
                let controllers = machine.controllers.get().ok_or(Errno::EINVAL)?;
                controllers.set_routes(arg)?;
            }
            KVM_IRQFD => {
                let controllers = machine.controllers.get().ok_or(Errno::EINVAL)?;
                controllers.wire(&uaccess::read(arg)?)?;
            }
            KVM_GET_CLOCK => {
                let offset = machine.clock_offset.load(Ordering::Relaxed);
                let clock = ClockData {
                    clock: time::since_boot().wrapping_add(offset),
                    ..ClockData::zeroed()
                };
                uaccess::write(arg, &clock)?;
            }
            KVM_SET_CLOCK => {
                let clock: ClockData = uaccess::read(arg)?;
                if clock.flags != 0 {
                    return Err(Errno::EINVAL);
                }
                let offset = clock.clock.wrapping_sub(time::since_boot());
                machine.clock_offset.store(offset, Ordering::Relaxed);
            }
            _ => return Err(Errno::ENOTTY),
        }
        Ok(0)
    }
}
