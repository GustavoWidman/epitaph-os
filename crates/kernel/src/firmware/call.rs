//! The thread that makes the calls, and how one ends that fails.

use alloc::boxed::Box;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use efi::{
    memory::{rights, Attributes},
    Status,
};
use epitaph_boot::{
    EfiMemoryDescriptor, UEFI_MEMORY_TYPE_MMIO, UEFI_MEMORY_TYPE_RUNTIME_SERVICES_CODE,
    UEFI_MEMORY_WB, UEFI_MEMORY_WC,
};

use spin::Once;

use super::{Firmware, FIRMWARE};
use crate::{
    arch::{firmware as arch, Arch, Cpu, CurrentArch, User},
    calls, irq, log,
    mm::{
        paging::{self, MapError, PageFlags},
        tlb::{self, Root},
        PhysAddr, VirtAddr, PAGE_SIZE, USER_END,
    },
    percpu, sched,
    sync::{IrqSpinLock, Mutex},
};

struct Request {
    service: u64,
    arguments: [u64; 5],
}

/// Held by whoever has the thread make a call. Says whether it runs.
static TURN: Mutex<bool> = Mutex::new(false);
static REQUEST: IrqSpinLock<Option<Request>> = IrqSpinLock::new(None);
static ASKED: sched::WaitQueue = sched::WaitQueue::new();
static STATUS: IrqSpinLock<Option<Status>> = IrqSpinLock::new(None);
static ANSWERED: sched::WaitQueue = sched::WaitQueue::new();

/// Forgets that a service failed, for a test that had one do so.
#[cfg(feature = "ktest")]
pub(crate) fn mend() {
    IS_BROKEN.store(false, Ordering::Relaxed);
}

/// The address space of the calls, once there was one.
static ROOT: Once<Root> = Once::new();
/// The CPU that runs a service, plus one, or 0. Nobody else calls one then.
static CALLING: AtomicUsize = AtomicUsize::new(0);
/// Whether a service raised an exception. Nobody knows what it left undone,
/// so there is no other call.
static IS_BROKEN: AtomicBool = AtomicBool::new(false);

/// Has the thread call `service`, and sleeps until that is done.
///
/// # Safety
///
/// `arguments` are what the service takes.
pub(super) unsafe fn make(service: u64, arguments: [u64; 5]) -> Status {
    let mut runs = TURN.lock();
    if !*runs {
        // What a call has on its stack is the firmware's, which may need
        // more than a system call.
        if sched::spawn_large("efi", serve).is_err() {
            return Status::OUT_OF_RESOURCES;
        }
        *runs = true;
    }
    *REQUEST.lock() = Some(Request { service, arguments });
    ASKED.wake_all();
    ANSWERED.wait_until(|| STATUS.lock().take())
}

fn serve() {
    let firmware = FIRMWARE.get().expect("a call names a service");
    let mut registers = Box::new(CurrentArch::new_user_context());
    loop {
        let request = ASKED.wait_until(|| REQUEST.lock().take());
        let status = match root(firmware) {
            _ if IS_BROKEN.load(Ordering::Relaxed) => Status::ABORTED,
            Some(root) => run(root, &mut registers, &request),
            None => Status::OUT_OF_RESOURCES,
        };
        *STATUS.lock() = Some(status);
        ANSWERED.wake_all();
    }
}

fn root(firmware: &Firmware) -> Option<&'static Root> {
    if let Some(root) = ROOT.get() {
        return Some(root);
    }
    match address_space(firmware) {
        Ok(root) => Some(ROOT.call_once(|| root)),
        Err(err) => {
            log!(Error, "efi: cannot map the runtime services: {err:?}");
            None
        }
    }
}

/// Has this CPU call `service` at once, on a machine that is about to stop:
/// the thread may never run again. Does nothing if a service runs, which may
/// be what has failed.
///
/// # Safety
///
/// `arguments` are what the service takes, and nothing needs the registers of
/// the program that ran last on this CPU.
pub(super) unsafe fn make_last(service: u64, arguments: [u64; 5]) -> Status {
    let Some(root) = FIRMWARE.get().and_then(root) else {
        return Status::OUT_OF_RESOURCES;
    };
    if IS_BROKEN.load(Ordering::Relaxed) || !take_turn() {
        return Status::ABORTED;
    }
    root.activate();
    // SAFETY: the root has the firmware's memory, this CPU alone makes a
    // call, and the rest is the caller's.
    let status = unsafe { arch::call(service, &arguments) };
    CALLING.store(0, Ordering::Release);
    tlb::deactivate();
    Status(status)
}

/// Whether no service runs, so that this CPU may call one.
fn take_turn() -> bool {
    let caller = percpu::this().id + 1;
    CALLING
        .compare_exchange(0, caller, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
}

/// Calls the service. Interrupts are served meanwhile, but no other task runs
/// on this CPU, as none does while the kernel is at work.
fn run(
    root: &Root,
    registers: &mut <CurrentArch as User>::UserContext,
    request: &Request,
) -> Status {
    // Only the last call of a machine that stops is not from this thread.
    if !take_turn() {
        return Status::ABORTED;
    }
    // The CPU may still have the registers of the program that ran last, and
    // the firmware uses them.
    // SAFETY: they are this thread's alone, and live as long as it does.
    unsafe { CurrentArch::save_user_context(registers) };
    percpu::this().registers.forget();
    root.activate();
    // SAFETY: the root has the firmware's memory, the registers are saved,
    // and this CPU alone makes a call. Who asks answers for the arguments.
    let status = unsafe { arch::call(request.service, &request.arguments) };
    CALLING.store(0, Ordering::Release);
    // A service that failed may have masked them.
    CurrentArch::cpu().enable_interrupts();
    tlb::deactivate();
    // SAFETY: as above.
    unsafe { CurrentArch::restore_user_context(registers) };
    Status(status)
}

/// What a service that raised an exception at `address` returns, or `None`
/// if no service did: the kernel's own code has failed, or an interrupt that
/// came during the call.
pub(crate) fn fault(address: u64, what: &dyn core::fmt::Display) -> Option<u64> {
    let is_calling = CALLING.load(Ordering::Relaxed) == percpu::this().id + 1;
    if !is_calling || calls::text().contains(address) || irq::on_stack() {
        return None;
    }
    IS_BROKEN.store(true, Ordering::Relaxed);
    log!(
        Error,
        "efi: a runtime service failed at {address:#x}, so none is called again: {what}"
    );
    Some(Status::ABORTED.0)
}

/// Makes a root that has the firmware's ranges where they are in memory.
fn address_space(firmware: &Firmware) -> Result<Root, MapError> {
    let table = paging::new_user_root().ok_or(MapError::OutOfMemory)?;
    let root = Root::new(table);
    let attributes = Attributes::parse(firmware.attributes);
    let result = firmware
        .ranges
        .iter()
        .try_for_each(|range| map(table, range, attributes));
    match result {
        Ok(()) => Ok(root),
        Err(err) => {
            root.release();
            paging::free_user_tables(table);
            paging::free_user_root(table);
            Err(err)
        }
    }
}

fn map(
    table: PhysAddr,
    range: &EfiMemoryDescriptor,
    attributes: Option<Attributes>,
) -> Result<(), MapError> {
    if range.end() > USER_END {
        return Err(MapError::OutOfVirtualSpace);
    }
    let is_code = range.memory_type == UEFI_MEMORY_TYPE_RUNTIME_SERVICES_CODE;
    let is_device = range.memory_type == UEFI_MEMORY_TYPE_MMIO;
    let cached = if is_device || range.attributes & (UEFI_MEMORY_WB | UEFI_MEMORY_WC) == 0 {
        PageFlags::DEVICE
    } else if range.attributes & UEFI_MEMORY_WB == 0 {
        PageFlags::COMBINE
    } else {
        PageFlags::READ
    };
    for address in (range.physical_start..range.end()).step_by(PAGE_SIZE) {
        let said = attributes.and_then(|table| table.of(address));
        let rights = rights(is_code, said.unwrap_or(range.attributes));
        let mut flags = PageFlags::PRIVATE | cached;
        if rights.write {
            flags = flags | PageFlags::WRITE;
        }
        if rights.execute {
            flags = flags | PageFlags::EXECUTE;
        }
        paging::map(table, VirtAddr::new(address), PhysAddr::new(address), flags)?;
    }
    Ok(())
}
