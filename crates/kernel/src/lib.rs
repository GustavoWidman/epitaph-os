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
pub mod device;
pub mod display;
pub mod dma;
pub mod dmi;
pub mod epoll;
pub mod eventfd;
pub mod exception;
pub mod exec;
mod fanotify;
pub mod fatal;
pub mod firmware;
pub mod fs;
pub mod futex;
mod hwmon;
pub mod inet;
pub mod initrd;
mod inotify;
mod input;
pub mod ipc;
pub mod irq;
#[cfg(all(feature = "kcov", target_arch = "x86_64"))]
mod kcov;
pub mod kexec;
#[cfg(all(feature = "kvm", target_arch = "x86_64"))]
pub mod kvm;
mod lkdtm;
pub mod locks;
pub mod log;
pub mod mm;
mod mmio;
pub mod namespace;
mod native;
pub mod netdev;
pub mod pci;
pub mod percpu;
mod perf;
pub mod pidfd;
pub mod pipe;
pub mod poll;
pub mod power;
pub mod process;
pub mod procfs;
mod profile;
mod psi;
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
mod trial;
pub mod uaccess;
pub mod unix;
pub mod uring;
mod usb;
pub mod vdso;
pub mod virtio_pci;
mod walk;

use alloc::boxed::Box;
use core::panic::PanicInfo;

use epitaph_boot::{
    elf::{Note, NOTE_BOOT_VERSION},
    BootInfo, BOOT_INFO_VERSION, RAM_END,
};
use errata::leaks::{Leak, NOT_AFFECTED};
use handover::Record;

use crate::{
    arch::{Arch, Cpu, CurrentArch, Paging, Platform, Serial},
    kexec::steps,
};

/// What the release begins with: the Linux whose interface programs may expect.
pub const LINUX: &str = "6.18.0-epitaph-";

/// The release that `uname` reports, from `main.rs`: [`LINUX`] and the version of
/// the project.
#[cfg(target_os = "none")]
pub fn release() -> &'static str {
    unsafe extern "Rust" {
        safe static EPITAPH_RELEASE: &'static str;
    }
    EPITAPH_RELEASE
}

/// No kernel is linked for a hosted target.
#[cfg(not(target_os = "none"))]
pub fn release() -> &'static str {
    "6.18.0-epitaph-0.0.0"
}

/// The version of the project.
pub fn version() -> &'static str {
    &release()[LINUX.len()..]
}

/// Tells a kernel that is about to start this one which boot information to
/// pass.
#[cfg(target_os = "none")]
#[used]
#[unsafe(link_section = ".note.epitaph")]
static BOOT_NOTE: Note<u32> = Note::new(NOTE_BOOT_VERSION, BOOT_INFO_VERSION);

/// Tells it which records of its programs this one reads.
#[cfg(target_os = "none")]
#[used]
#[unsafe(link_section = ".note.epitaph")]
static HANDOVER_NOTE: Note<handover::note::Accepts> = Note::new(
    epitaph_boot::elf::NOTE_HANDOVER,
    handover::note::Accepts::new(epitaph_boot::map::FRAME_NOTE_SIZE as u32, native::REVISION),
);

/// Tells it which settings of the last kernel this one takes.
#[cfg(target_os = "none")]
#[used]
#[unsafe(link_section = ".note.epitaph")]
static SETTINGS_NOTE: Note<[u8; procfs::settings::PATHS.len()]> =
    Note::new(epitaph_boot::elf::NOTE_SETTINGS, procfs::settings::PATHS);

/// The kernel's high entry. The loader jumps to `_start` with the
/// direct-map address of the boot info; `_start` switches to the boot stack
/// and calls this.
///
/// # Safety
///
/// Called once, by `_start`, with the pointer the loader passed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn kernel_main(boot_info: *const BootInfo) -> ! {
    steps::begin();
    CurrentArch::exceptions().install();

    let boot_info = match unsafe { boot_info.as_ref() } {
        Some(boot_info) if boot_info.version == BOOT_INFO_VERSION => boot_info,
        _ => fail("boot info missing or from another loader version"),
    };
    cmdline::init(boot_info);
    fatal::init();
    let skipped = match mm::init(boot_info) {
        Ok(skipped) => skipped,
        Err(err) => fail_without_memory(boot_info, err),
    };
    log::init();
    firmware::init(boot_info);
    CurrentArch::serial().init(boot_info.rsdp_addr);
    // A failure of what follows needs the way to reset the machine.
    power::init(boot_info.rsdp_addr);
    // It may have microcode for the CPU in front.
    if let Err(err) = initrd::init(boot_info) {
        fail(format_args!("cannot map the initramfs: {err:?}"));
    }
    CurrentArch::init_kernel_address_space();
    steps::end("firmware's tables read, initramfs mapped");
    if skipped != 0 {
        log!(
            Warning,
            "{} KiB of RAM stay unused, past the {RAM_END:#x} that the kernel reaches",
            skipped / 1024,
        );
    }
    display::init(boot_info);
    dmi::init(boot_info);
    steps::end("display mapped");

    let stats = mm::stats();
    kprintln!(
        "Epitaph kernel entered version={} entry={:#018x} memory_total_kib={} memory_free_kib={} initrd_bytes={}",
        version(),
        kernel_main as *const () as usize,
        stats.total_bytes / 1024,
        stats.free_bytes / 1024,
        initrd::archive().len(),
    );
    let left = mm::left::take();
    if let Some(record) = &left {
        if let Some(left) = &record.log {
            log::record::go_on_from(left);
        }
        kprintln!(
            "Epitaph goes on from the last kernel, with {} programs",
            record.processes.len(),
        );
        random::go_on_from(&record.machine);
        if let Some(network) = &record.network {
            inet::go_on_from(network);
        }
    }

    terminal::console::init();
    let boot_cpu = percpu::create(0, CurrentArch::hardware_id());
    percpu::install(boot_cpu);
    percpu::set_online(boot_cpu);
    let madt = match acpi::Madt::read(boot_info.rsdp_addr) {
        Ok(madt) => madt,
        Err(err) => fail(format_args!("cannot read the ACPI MADT: {err:?}")),
    };
    #[cfg(feature = "ktest")]
    test::reach("platform");
    steps::end("first lines");
    CurrentArch::init_platform(&madt);
    time::init(left.as_ref().map(|record| &record.clock));
    steps::end("clock goes on");
    trial::begin();
    vdso::init();
    sched::pressure::init();
    sched::init_cpu();
    sched::locks::init();
    trial::watch();
    kprintln!(
        "Epitaph cpu {} up hardware_id={:#x} clock_hz={} realtime_s={}",
        percpu::this().id,
        percpu::this().hardware_id,
        CurrentArch::clock_hz(),
        time::realtime().as_secs(),
    );
    interruptibly(|| {
        #[cfg(feature = "ktest")]
        test::reach("devices");
        pci::init(boot_info.rsdp_addr);
        trial::hardware::find(left.is_some());
    });
    steps::end("PCI functions found");
    random::init(boot_info);
    smp::start_secondary_cpus(&madt);
    steps::end("CPUs up");
    if arch::leak(Leak::Meltdown) != NOT_AFFECTED {
        log!(
            Warning,
            "Epitaph cpu leaks: any program can read all memory (Meltdown), see \
             /sys/devices/system/cpu/vulnerabilities",
        );
    }
    interruptibly(|| {
        inet::memory::init();
        inet::netfilter::init();
        netdev::init();
    });
    random::start();

    if let Err(err) = sched::spawn_large("init", || finish_boot(left)) {
        fail(format_args!("cannot start the init thread: {err:?}"));
    }
    sched::idle()
}

/// Runs a part of the boot with interrupts on, so that a trial ends if it
/// hangs. Only the timer, the serial port and other CPUs interrupt it. Their
/// handlers find the idle task and an empty queue, and switch no task.
fn interruptibly(part: impl FnOnce()) {
    CurrentArch::cpu().enable_interrupts();
    part();
    CurrentArch::cpu().disable_interrupts();
}

#[cfg(feature = "ktest")]
fn finish_boot(_left: Option<Box<Record>>) {
    if test::probes() {
        arch::run_probe()
    }
    dev::rtc::set_wall_clock();
    time::wall::go_on();
    console::port::start_queue();
    checksum_with_instructions();
    firmware::crash::start();
    device::probe(&[]);
    netdev::backlog::start();
    netdev::bridge::start();
    psi::start();
    sched::load::start();
    // The rest of a boot does this with the root filesystem.
    mm::frame::set_reclaim(fs::caches::reclaim_at_once);
    test::run()
}

#[cfg(not(feature = "ktest"))]
fn finish_boot(left: Option<Box<Record>>) {
    dev::rtc::set_wall_clock();
    time::wall::go_on();
    console::port::start_queue();
    checksum_with_instructions();
    firmware::crash::start();
    if let Some(record) = &left {
        expect_what_was_left(record);
    }
    steps::end("network ready for cards");
    device::probe(left.as_ref().map_or(&[], |record| &record.pci_functions));
    steps::end("drivers started");
    netdev::backlog::start();
    netdev::bridge::start();
    psi::start();
    sched::load::start();
    process::start_init(left)
}

/// Has the disks and the interfaces of `record` be known once they are found,
/// and its packet filter go on. It is never inlined, so that what it needs is
/// not on the stack below the mount of the root.
#[cfg(not(feature = "ktest"))]
#[inline(never)]
fn expect_what_was_left(record: &Record) {
    use handover::parts::{of_net, INITIAL};

    if let Err(why) = block::known::expect(record) {
        fail(format_args!("cannot go on with the disks: {why}"));
    }
    if let Err(why) = block::loop_device::record::expect(record) {
        fail(format_args!("cannot go on with the loop disks: {why}"));
    }
    block::number_past(record);
    if let Err(why) = block::zram::record::go_on(record) {
        fail(format_args!("cannot go on with the disks in memory: {why}"));
    }
    block::settings::expect(&record.disk_settings);
    if let Err(why) = terminal::vt::record::expect(record) {
        fail(format_args!(
            "cannot go on with the virtual consoles: {why}"
        ));
    }
    // The others are there later.
    netdev::known::expect(&record.interfaces);
    let (net, number) = (&namespace::Net::INITIAL, INITIAL);
    if let Some(all) = of_net(&record.all_interfaces, number).first() {
        let interfaces = of_net(&record.interfaces, number);
        let devices = of_net(&record.tun_devices, number);
        if let Err(why) = netdev::known::take_again(net, all, interfaces, devices) {
            fail(format_args!("cannot go on with the network: {why:?}"));
        }
    }
    // No packet comes before the filter is whole, as no card is there.
    if let Err(why) = inet::netfilter::record::go_on(record, net, number) {
        fail(format_args!("cannot go on with the packet filter: {why}"));
    }
}

/// Has the disk filesystems compute their checksums with the CPU's CRC-32C
/// instructions, once every CPU is up and before any of them is read.
fn checksum_with_instructions() {
    if arch::has_crc32c() {
        // SAFETY: every CPU has them, and no CPU comes up after this.
        unsafe { checksum::use_instructions() }
    }
}

pub fn panic(info: &PanicInfo<'_>) -> ! {
    let panic = Panic(info);
    fatal::stop_others();
    {
        let _console = console::hold();
        // Before the panic, as the calls that led to it follow that at once.
        if mm::frame::may_be_short() {
            console::print_unlocked(format_args!("{}\n", mm::Report));
        }
        console::print_unlocked(format_args!("Epitaph panic: {panic}\n"));
        calls::Stop::here().print();
        #[cfg(feature = "ktest")]
        test::abort("panic", &format_args!("panic: {panic}"));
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

/// Stops a kernel that has no allocator. It reaches the serial port and what
/// resets the machine all the same, if it has the direct map to find them by.
fn fail_without_memory(boot_info: &BootInfo, reason: mm::InitError) -> ! {
    if boot_info.phys_offset == mm::PHYS_OFFSET {
        CurrentArch::serial().init(boot_info.rsdp_addr);
        power::init(boot_info.rsdp_addr);
    }
    fail(reason)
}

fn fail(reason: impl core::fmt::Display) -> ! {
    fatal::stop_others();
    {
        // The serial port shows it whatever the command line says of
        // consoles, as it does a panic.
        let _console = console::hold();
        console::print_unlocked(format_args!("Epitaph boot failed: {reason}\n"));
    }
    fatal::end()
}
