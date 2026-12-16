#![no_std]
// A disk's request leads to its task, process, namespaces and packets, all of
// which the compiler follows to see that another CPU may have it.
#![recursion_limit = "256"]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod acpi;
pub mod aio;
pub mod arch;
pub mod block;
mod calls;
pub mod cgroup;
pub mod cmdline;
pub mod console;
pub mod dev;
pub mod epoll;
pub mod eventfd;
pub mod exception;
pub mod exec;
pub mod fatal;
pub mod fs;
pub mod futex;
pub mod inet;
pub mod initrd;
mod inotify;
pub mod ipc;
pub mod irq;
pub mod locks;
pub mod log;
pub mod mm;
mod mmio;
pub mod namespace;
pub mod netdev;
pub mod pci;
pub mod percpu;
pub mod pidfd;
pub mod pipe;
pub mod poll;
pub mod power;
pub mod process;
pub mod procfs;
mod profile;
pub mod random;
pub mod sched;
pub mod sigio;
pub mod signalfd;
pub mod smp;
mod stamp;
pub mod sync;
mod syscall;
pub mod sysfs;
mod sysrq;
pub mod terminal;
#[cfg(feature = "ktest")]
mod test;
pub mod time;
pub mod timerfd;
mod trap;
pub mod uaccess;
pub mod unix;
pub mod uring;
pub mod vdso;
pub mod virtio_pci;

use core::panic::PanicInfo;

use epitaph_boot::{BootInfo, BOOT_INFO_VERSION};

use crate::arch::{Arch, CurrentArch, Paging, Platform, Serial};

/// The kernel's high entry. The loader jumps to `_start` with the
/// direct-map address of the boot info; `_start` switches to the boot stack
/// and calls this.
///
/// # Safety
///
/// Called once, by `_start`, with the pointer the loader passed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kernel_main(boot_info: *const BootInfo) -> ! {
    CurrentArch::exceptions().install();

    let boot_info = match unsafe { boot_info.as_ref() } {
        Some(boot_info) if boot_info.version == BOOT_INFO_VERSION => boot_info,
        _ => fail("boot info missing or from another loader version"),
    };
    if let Err(err) = mm::init(boot_info) {
        fail(match err {
            mm::InitError::BadBootInfo => "boot info does not describe this kernel's layout",
            mm::InitError::NoMemoryForPageInfo => "no memory for the page info array",
        });
    }
    initrd::init(boot_info);
    cmdline::init(boot_info);
    log::init();
    fatal::init();
    CurrentArch::serial().init();
    CurrentArch::init_kernel_address_space();

    let stats = mm::stats();
    kprintln!(
        "Epitaph kernel entered entry={:#018x} memory_total_kib={} memory_free_kib={} initrd_bytes={}",
        kernel_main as *const () as usize,
        stats.total_bytes / 1024,
        stats.free_bytes / 1024,
        initrd::archive().len(),
    );

    terminal::console::init();
    let boot_cpu = percpu::create(0, CurrentArch::hardware_id());
    percpu::install(boot_cpu);
    percpu::set_online(boot_cpu);
    let madt = match acpi::Madt::read(boot_info.rsdp_addr) {
        Ok(madt) => madt,
        Err(err) => fail(format_args!("cannot read the ACPI MADT: {err:?}")),
    };
    power::init(boot_info.rsdp_addr);
    pci::init(boot_info.rsdp_addr);
    CurrentArch::init_platform(&madt);
    time::init();
    vdso::init();
    sched::init_cpu();
    kprintln!(
        "Epitaph cpu {} up hardware_id={:#x} clock_hz={} realtime_s={}",
        percpu::this().id,
        percpu::this().hardware_id,
        CurrentArch::clock_hz(),
        time::realtime().as_secs(),
    );
    random::init(boot_info);
    smp::start_secondary_cpus(&madt);
    inet::netfilter::init();
    netdev::init();
    random::start();

    if let Err(err) = sched::spawn("init", finish_boot) {
        fail(format_args!("cannot start the init thread: {err:?}"));
    }
    sched::idle()
}

#[cfg(feature = "ktest")]
fn finish_boot() {
    probe_devices();
    test::run()
}

#[cfg(all(not(feature = "ktest"), feature = "probe"))]
fn finish_boot() {
    arch::run_probe()
}

#[cfg(all(not(feature = "ktest"), not(feature = "probe")))]
fn finish_boot() {
    probe_devices();
    process::start_init()
}

/// Brings up the PCI devices the kernel has drivers for. Runs on the init
/// thread, which may sleep while a driver reads a disk.
#[cfg(any(feature = "ktest", not(feature = "probe")))]
fn probe_devices() {
    for function in pci::functions() {
        if random::virtio_rng::matches(&function) {
            random::virtio_rng::probe(function);
        } else if block::virtio_blk::matches(&function) {
            block::virtio_blk::probe(function);
        } else if block::virtio_scsi::matches(&function) {
            block::virtio_scsi::probe(function);
        } else if block::nvme::matches(&function) {
            block::nvme::probe(function);
        }
    }
    for function in pci::functions() {
        if netdev::virtio_net::matches(&function) {
            netdev::virtio_net::probe(function);
        }
    }
}

pub fn panic(info: &PanicInfo<'_>) -> ! {
    let panic = Panic(info);
    fatal::stop_others();
    {
        let _console = console::hold();
        console::print_unlocked(format_args!("Epitaph panic: {panic}\n"));
        calls::Stop::here().print();
        #[cfg(feature = "ktest")]
        test::abort_on_panic(&panic);
    }
    #[cfg(not(feature = "ktest"))]
    fatal::end()
}

/// A panic's message and where it was raised.
struct Panic<'a>(&'a PanicInfo<'a>);

impl core::fmt::Display for Panic<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0.message())?;
        if let Some(location) = self.0.location() {
            write!(f, " at {}:{}", location.file(), location.line())?;
        }
        Ok(())
    }
}

fn fail(reason: impl core::fmt::Display) -> ! {
    fatal::stop_others();
    log!(Emergency, "Epitaph boot failed: {reason}");
    fatal::end()
}
