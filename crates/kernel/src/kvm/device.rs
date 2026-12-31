//! `/dev/kvm`, which makes the machines and says what they can have.

use alloc::{sync::Arc, vec::Vec};

use ::kvm::{interface, msr};
use abi::kvm::*;
use spin::Once;
use vfs::{Dev, Errno, FileOps, OpenFile, PollEvents, Result};

use super::{
    host,
    machine::{self, Machine},
    runner,
};
use crate::{arch::x86_64::svm, dev, mm::asked, process, syscall, uaccess};

pub(crate) const DEV: Dev = Dev::new(10, 232);

/// A guest makes the CPU guess for others on the same core, so not everybody
/// has it: only root and whoever `udev` gives it to.
pub(crate) static NODE: dev::Node = dev::Node {
    name: b"kvm",
    dev: DEV,
    perm: 0o660,
    class: "misc",
};

/// Whether this machine can have others in it.
pub(crate) fn is_there() -> bool {
    static IS_THERE: Once<bool> = Once::new();
    *IS_THERE.call_once(|| svm::missing().is_none())
}

pub(crate) struct Device;

impl FileOps for Device {
    fn read(&self, _: &OpenFile, _: &mut [u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn write(&self, _: &OpenFile, _: &[u8]) -> Result<usize> {
        Err(Errno::EINVAL)
    }

    fn poll(&self, _: &OpenFile) -> PollEvents {
        dev::mem::ALWAYS_READY
    }

    fn ioctl(&self, _: &OpenFile, cmd: u32, arg: u64) -> Result<u64> {
        Ok(match cmd {
            KVM_GET_API_VERSION if arg == 0 => KVM_API_VERSION as u64,
            KVM_CHECK_EXTENSION => extension(arg),
            // The one type is the usual one.
            KVM_CREATE_VM if arg == 0 => {
                let machine = Machine::new(&process::current().thread().mm())?;
                install(Arc::new(machine::File(Arc::new(machine))))?
            }
            KVM_GET_VCPU_MMAP_SIZE if arg == 0 => runner::MAPPED as u64,
            KVM_GET_SUPPORTED_CPUID => {
                let mut entries = Vec::new();
                host().supported(|entry| {
                    asked::grow(&mut entries, 1)?;
                    entries.push(interface::cpuid_of(&entry));
                    Ok(())
                })?;
                write_cpuid(arg, &entries)?
            }
            KVM_GET_MSR_INDEX_LIST => {
                let room: u32 = uaccess::read(arg)?;
                uaccess::write(arg, &(msr::LIST.len() as u32))?;
                if (room as usize) < msr::LIST.len() {
                    return Err(Errno::E2BIG);
                }
                uaccess::write_all(arg + 4, &msr::LIST)?;
                0
            }
            KVM_X86_GET_MCE_CAP_SUPPORTED => {
                uaccess::write(arg, &(msr::BANKS as u64 | msr::BANKS_HAVE_CONTROL))?;
                0
            }
            _ => return Err(Errno::EINVAL),
        })
    }
}

/// Gives the caller a descriptor for `ops`, which `execve` closes.
pub(super) fn install(ops: Arc<dyn FileOps>) -> Result<u64> {
    let file = syscall::event::open(ops, false)?;
    Ok(process::install(file, true)? as u64)
}

/// What the machines have of what Linux's may, by its number. The rest is 0.
pub(super) fn extension(number: u64) -> u64 {
    match number {
        KVM_CAP_IRQCHIP
        | KVM_CAP_USER_MEMORY
        | KVM_CAP_SET_TSS_ADDR
        | KVM_CAP_EXT_CPUID
        | KVM_CAP_MP_STATE
        | KVM_CAP_SYNC_MMU
        | KVM_CAP_DESTROY_MEMORY_REGION_WORKS
        | KVM_CAP_USER_NMI
        | KVM_CAP_JOIN_MEMORY_REGIONS_WORKS
        | KVM_CAP_IRQFD
        | KVM_CAP_SET_IDENTITY_MAP_ADDR
        | KVM_CAP_ADJUST_CLOCK
        | KVM_CAP_INTERNAL_ERROR_DATA
        | KVM_CAP_VCPU_EVENTS
        | KVM_CAP_DEBUGREGS
        | KVM_CAP_X86_ROBUST_SINGLESTEP
        | KVM_CAP_XSAVE
        | KVM_CAP_XCRS
        | KVM_CAP_GET_TSC_KHZ
        | KVM_CAP_TSC_DEADLINE_TIMER
        | KVM_CAP_SIGNAL_MSI
        | KVM_CAP_READONLY_MEM
        | KVM_CAP_ENABLE_CAP_VM
        | KVM_CAP_CHECK_EXTENSION_VM
        | KVM_CAP_SPLIT_IRQCHIP
        | KVM_CAP_IMMEDIATE_EXIT => 1,
        KVM_CAP_NR_VCPUS => crate::percpu::online().iter().count() as u64,
        KVM_CAP_MAX_VCPUS => machine::MOST_CPUS as u64,
        KVM_CAP_MAX_VCPU_ID => machine::CPU_IDS as u64,
        KVM_CAP_NR_MEMSLOTS => ::kvm::slots::MOST as u64,
        KVM_CAP_IRQ_ROUTING => ::kvm::routes::MOST as u64,
        KVM_CAP_MCE => msr::BANKS as u64,
        _ => 0,
    }
}

/// Writes `entries` to the `struct kvm_cpuid2` at `at`, which says how many it
/// has room for.
pub(super) fn write_cpuid(at: u64, entries: &[CpuidEntry2]) -> Result<u64> {
    let room: u32 = uaccess::read(at)?;
    if (room as usize) < entries.len() {
        return Err(Errno::E2BIG);
    }
    uaccess::write(at, &(entries.len() as u32))?;
    uaccess::write_all(at + 8, entries)?;
    Ok(0)
}
