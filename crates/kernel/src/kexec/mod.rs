//! Starting another kernel in place of this one, without the firmware.
//!
//! `kexec_file_load` does the work of the loader while this kernel runs on:
//! it copies the next one into free memory, builds its page tables and its
//! boot information, and checks what can be checked. `reboot` then brings the
//! devices, the other CPUs and the interrupt controllers to rest and enters
//! it. The way from there takes no memory for the next kernel, whose frames are
//! all its own by then, but for its boot information: that goes over this
//! kernel's notes on frames at the very end. A driver may map the registers of
//! its device once more to stop it, which takes address space and perhaps a page
//! table. If a part of the machine does not come to rest, the machine resets
//! through the firmware, as the next kernel's memory would not be safe from it.

pub(crate) mod kept;
mod load;
pub(crate) mod memory;
pub(crate) mod programs;
pub(crate) mod steps;

use alloc::{boxed::Box, format, string::String, sync::Arc, vec::Vec};
use core::{
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use ::cred::Capability;
use abi::Errno;
use handover::{
    note::has_setting,
    parts::{Kind, KnownNet, NetNamespace, Network, Setting, TcpConnection, INITIAL},
    Record,
};

#[cfg(feature = "handover")]
use crate::cmdline;
use crate::{
    arch::kexec::{mask_lines, quiet_cpu, quiet_platform},
    block::{lower::Looked, mapper, zram, Shutdown},
    console, device, fatal,
    fs::{
        self,
        fuse::gate::{self, Gate},
        nfs, nfsd,
        rest::{self, Rest},
    },
    inet, kprintln, log,
    mm::{frame, swap},
    namespace::{self, Net, NetNs},
    netdev::{config, made, qdisc, quiet::Quiet, tun, wireguard},
    percpu::{self, CpuSet},
    power,
    process::{self, leave::Everybody, rest::Freeze, Process},
    procfs::settings,
    sched,
    sync::IrqSpinLock,
    syscall::{self, bpf},
    time::{self, wall, Instant},
    trial::hardware::Pause,
    uaccess,
};
pub use load::Roots;
use load::{Next, Takes};
use memory::list_of;
use programs::{refused, Holding, Programs};

const UNLOAD: u64 = 1 << 0;
const ON_CRASH: u64 = 1 << 1;
const NO_INITRAMFS: u64 = 1 << 2;
const DEBUG: u64 = 1 << 3;
const NO_CMA: u64 = 1 << 4;
const FORCE_DTB: u64 = 1 << 5;
/// Epitaph's own: the programs go on under the next kernel. Linux has its
/// flags from the lowest bit on, and answers `EINVAL` to this one.
const KEEP_PROGRAMS: u64 = 1 << 31;
/// What asks for nothing that would be different here.
const IGNORED: u64 = DEBUG | NO_CMA | FORCE_DTB;

/// The longest command line, with the zero at its end.
const MOST_COMMAND_LINE: u64 = 4096;

/// How long the wipe of all keys may take. It is less than a tenth of a second
/// for a million of them.
const WIPE_LIMIT: Duration = Duration::from_secs(5);
/// How long the start waits at most for the pages that the next kernel writes
/// first. A machine with 1 TiB of memory has 4 GiB of them.
const TOUCH_LIMIT: Duration = Duration::from_secs(2);

/// `kernel.kexec_load_disabled`: if not zero, nobody loads a kernel or
/// unloads the one there is.
pub static DISABLED: AtomicU32 = AtomicU32::new(0);

/// What starts next.
static NEXT: IrqSpinLock<Option<Box<Next>>> = IrqSpinLock::new(None);
static IS_LOADED: AtomicBool = AtomicBool::new(false);

/// Held by who loads, unloads or starts a kernel. Others do not wait for it.
struct Turn;

static TAKEN: AtomicBool = AtomicBool::new(false);

impl Turn {
    fn take() -> Result<Self, Errno> {
        match TAKEN.swap(true, Ordering::Acquire) {
            false => Ok(Turn),
            true => Err(Errno::EBUSY),
        }
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        TAKEN.store(false, Ordering::Release);
    }
}

/// Whether there is a kernel to start.
pub fn is_loaded() -> bool {
    IS_LOADED.load(Ordering::Relaxed)
}

/// `kexec_file_load`: gets the kernel in the file `kernel` ready to start,
/// with the initramfs in `initramfs`, in place of the one that was ready
/// before; or with `UNLOAD` just drops that one. A kernel for a crash is not
/// supported.
pub fn file_load(
    kernel: i32,
    initramfs: i32,
    command_line_len: u64,
    command_line: u64,
    flags: u64,
) -> Result<u64, Errno> {
    process::require(Capability::SysBoot)?;
    if DISABLED.load(Ordering::Relaxed) != 0 {
        return Err(Errno::EPERM);
    }
    if flags & !(UNLOAD | ON_CRASH | NO_INITRAMFS | IGNORED | KEEP_PROGRAMS) != 0 {
        return Err(Errno::EINVAL);
    }
    // No program is left after a crash, and an unload starts no kernel.
    if flags & KEEP_PROGRAMS != 0 && flags & (UNLOAD | ON_CRASH) != 0 {
        return Err(Errno::EINVAL);
    }
    let _turn = Turn::take()?;
    if flags & ON_CRASH != 0 {
        return Err(Errno::EINVAL);
    }
    if flags & UNLOAD != 0 {
        replace(None);
        return Ok(0);
    }
    let kernel = load::read_kernel(kernel)?;
    let image = load::parse(&kernel)?;
    if flags & KEEP_PROGRAMS != 0 {
        load::check_programs(&image)?;
    }
    let mut supply = load::supply();
    let initramfs = match flags & NO_INITRAMFS {
        0 => Some(load::read_initramfs(initramfs, &mut supply)?),
        _ => None,
    };
    let mut text = alloc::vec::Vec::new();
    if command_line_len > MOST_COMMAND_LINE {
        return Err(Errno::EINVAL);
    }
    text.resize(command_line_len as usize, 0);
    uaccess::copy_from_user(command_line, &mut text)?;
    if text.last().is_some_and(|&byte| byte != 0) {
        return Err(Errno::EINVAL);
    }
    let keeps_programs = flags & KEEP_PROGRAMS != 0;
    let next = Next::new(&image, initramfs, &text, keeps_programs, &mut supply)?;
    replace(Some(Box::new(next)));
    Ok(0)
}

fn replace(next: Option<Box<Next>>) {
    IS_LOADED.store(next.is_some(), Ordering::Relaxed);
    let old = core::mem::replace(&mut *NEXT.lock(), next);
    drop(old);
}

/// Starts the loaded kernel, from which there is no way back. Returns only if
/// there is none, or somebody loads one right now.
pub fn start() -> Errno {
    let _turn = match Turn::take() {
        Ok(turn) => turn,
        Err(busy) => return busy,
    };
    // For tests that have all programs rest over and over, whatever they are at.
    #[cfg(feature = "handover")]
    if cmdline::value("epitaph.handover") == Some("rest") {
        let mut still = Still::default();
        let rested = have_programs_rest(&mut still, &[]);
        let in_the_way = core::mem::take(&mut still.in_the_way);
        drop(still);
        for line in in_the_way.lines() {
            log!(Info, "Epitaph puts off a rest: {line}");
        }
        return match rested {
            Ok(()) => Errno::ECANCELED,
            // A server that never answers keeps whoever waits for it.
            Err(_) if !in_the_way.is_empty() => Errno::EAGAIN,
            Err(why) => why,
        };
    }
    let Some(mut next) = NEXT.lock().take() else {
        return Errno::EINVAL;
    };
    let pause = Pause::before(next.watchdog());
    // What the caller did before may have gone deeper than all of this.
    let before = sched::current().stack_left();
    // What fails here changes nothing, and all goes on once `still` goes.
    let mut still = Still::default();
    let left = next.leave_programs(|takes| {
        touch_notes();
        rest::write_ahead()?;
        nfs::write_ahead()?;
        find_programs(&mut still, takes)
    });
    let left = left.and_then(|programs| match &still.programs {
        #[cfg(feature = "handover")]
        Some(freeze) if is_given_up() => {
            freeze.give_up(&"this is a test of that");
            Err(Errno::ECANCELED)
        }
        Some(freeze) if !freeze.is_whole() => {
            freeze.give_up(&"a program ended meanwhile");
            Err(Errno::EBUSY)
        }
        _ => Ok(programs),
    });
    let mut programs = match left {
        #[cfg(feature = "handover")]
        Ok(Some(mut programs)) if cmdline::value("epitaph.handover") == Some("damaged") => {
            programs.damage();
            Some(programs)
        }
        Ok(programs) => programs,
        Err(why) => {
            let held_from = still.held_from;
            let in_the_way = core::mem::take(&mut still.in_the_way);
            drop(still);
            say_how_long(held_from);
            // Nobody stands still for a slow console.
            for line in in_the_way.lines() {
                log!(Error, "Epitaph cannot leave its programs: {line}");
            }
            *NEXT.lock() = Some(next);
            return why;
        }
    };
    let after = sched::current().stack_left();
    // The record has keys, and was written and read again on this stack.
    sched::wipe_stack();
    say_how_long(still.held_from);
    move_to_boot_cpu();
    if let Some((left, before)) = after.zip(before) {
        log!(
            Info,
            "Epitaph leaving stack bytes left={left}, before={before}"
        );
    }
    kprintln!("Epitaph starts the next kernel");
    pause.begin();
    let has_wiped = wipe_keys(&mut programs);
    steps::end("last words");
    if let Err(why) = device::shut_down(Shutdown::NextKernel) {
        reset_instead(why);
    }
    if !device::poll(WIPE_LIMIT, || has_wiped.load(Ordering::Acquire)) {
        reset_instead("the keys are not wiped in time");
    }
    steps::end("keys wiped");
    // Not before the devices stop, as a disk may still be written to by then,
    // and a tunnel may carry packets.
    if let Err(why) = mapper::forget().and_then(|()| wireguard::forget_keys()) {
        reset_instead(why);
    }
    console::port::finish();
    steps::end("console written");
    // What came since may have taken a while.
    pause.begin();
    mask_lines();
    // Another CPU may stop with a lock held, so from here on nothing takes one
    // that is held with interrupts on.
    if let Err(cpu) = fatal::park_others() {
        reset_instead(format_args!("CPU {cpu} does not stop"));
    }
    quiet_cpu();
    if !quiet_platform() {
        reset_instead("an interrupt controller does not stop");
    }
    steps::end("CPUs and interrupts off");
    next.leave_steps();
    // SAFETY: nothing else runs, and nothing outside the CPU writes to memory.
    unsafe { next.enter() }
}

/// Wipes the payloads of all keys, those that the record was written from too,
/// as nobody clears the memory that this kernel leaves. The next one wipes the
/// pages of the record. The result tells when it is done: a thread does it
/// while the devices stop, which takes longer unless there are many thousands
/// of keys.
fn wipe_keys(programs: &mut Option<Programs>) -> Arc<AtomicBool> {
    let has_wiped = Arc::new(AtomicBool::new(false));
    let recorded = programs.as_mut().map(Programs::take_keys);
    let tells = has_wiped.clone();
    let thread = sched::spawn("wipe-keys", move || {
        drop(recorded);
        syscall::keys::ALL.forget();
        tells.store(true, Ordering::Release);
    });
    if thread.is_err() {
        syscall::keys::ALL.forget();
        has_wiped.store(true, Ordering::Relaxed);
    }
    has_wiped
}

/// For tests of a start that fails once all is written down, of which
/// `epitaph.handover=refuses:300` has the first 300.
#[cfg(feature = "handover")]
fn is_given_up() -> bool {
    static DONE: AtomicU32 = AtomicU32::new(0);
    let wanted = cmdline::value("epitaph.handover").and_then(|it| it.strip_prefix("refuses:"));
    let wanted = wanted.and_then(|count| count.parse().ok()).unwrap_or(0);
    DONE.fetch_add(1, Ordering::Relaxed) < wanted
}

/// Logs how long programs stood still, whether the next kernel starts or not.
fn say_how_long(held_from: Option<Instant>) {
    if let Some(from) = held_from {
        let us = time::now().saturating_duration_since(from).as_micros();
        log!(Info, "Epitaph held its programs for {us} us");
    }
}

/// What stands still from before the record is made until the next kernel has
/// the machine. What programs use goes on before them.
#[derive(Default)]
struct Still {
    network: Option<Quiet>,
    files: Option<Rest>,
    /// That of this machine, for others.
    server: Option<nfsd::rest::Rest>,
    servers: Option<nfs::Rest>,
    clock: Option<wall::Held>,
    disks: Option<zram::record::Held>,
    swap: Option<swap::record::Held>,
    programs: Option<Freeze>,
    gate: Option<Gate>,
    held_from: Option<Instant>,
    /// Lines for the log, which come once all this goes on.
    in_the_way: String,
}

/// Has the host of a virtual machine bring in the pages of this kernel's notes
/// on frames. It may have moved those that were not used for long to a disk,
/// and brings each one back at the first store. The next kernel writes its own
/// notes in their place before anything else, and would wait for each while
/// programs stand still.
fn touch_notes() {
    let touched = frame::touch_notes(TOUCH_LIMIT);
    if touched.late != 0 || touched.done < touched.pages {
        log!(
            Info,
            "Epitaph waited {} us for {} pages of its notes on frames, and touched {} of {}",
            touched.waited.as_micros(),
            touched.late,
            touched.done,
            touched.pages
        );
    }
}

/// What the next kernel gets to go on with. From then on no program runs and no
/// file changes until `still` is dropped. `EBUSY` if there is something that
/// the next kernel cannot take, which the log names. That one has said what it
/// `takes`.
///
/// Never inlined, as writing the record needs the room on the stack that this
/// has taken.
#[inline(never)]
fn find_programs(still: &mut Still, takes: &Takes) -> Result<Holding, Errno> {
    // Tests of the way alone, with whatever runs.
    #[cfg(feature = "handover")]
    if let Some("nothing" | "damaged") = cmdline::value("epitaph.handover") {
        still.held_from = Some(time::now());
        steps::begin();
        let rest = still.files.insert(rest::begin_after(Looked::default())?);
        still.clock = Some(wall::hold());
        let quiet = still.network.insert(quiet_network()?);
        let network = inet::record::recorded(quiet.since());
        let nothing =
            process::leave::nothing(&crate::namespace::UtsNs::current(), rest.take_parts())?;
        return Ok(nothing.with_network(network));
    }
    // While everything runs, so that nobody waits in vain for those that such
    // things keep from resting, nor for what takes long.
    still.in_the_way = process::survey::before_rest()?;
    if !still.in_the_way.is_empty() {
        return Err(Errno::EBUSY);
    }
    bpf::record::try_programs()?;
    let starts = Looked::ahead()?;
    let carriers = process::carriers::all()?;
    have_programs_rest(still, &carriers)?;
    steps::end("programs at rest");
    let current = process::current();
    let freeze = still.programs.as_ref().ok_or(Errno::EINVAL)?;
    still.swap = Some(swap::record::Held::begin());
    let rested = freeze.lasts().as_micros();
    // This holds what programs have open, and one that ran and closed something
    // would find it open still.
    still.in_the_way = process::survey::filter()?;
    let changed = look_around(takes, &mut still.in_the_way)?;
    let looked = freeze.lasts().as_micros();
    steps::end("nothing in the way");
    log!(
        Info,
        "Epitaph has its programs at rest after {rested} us, and nothing in the way after {looked} us"
    );
    // As long as there is a way to them.
    match &still.servers {
        Some(servers) => servers.check(&mut still.in_the_way)?,
        None => {
            still.servers = Some(
                nfs::Rest::begin(&mut still.in_the_way)
                    .inspect_err(|_| nfsd::rest::name_the_asked(&mut still.in_the_way))?,
            )
        }
    }
    // Those may be of this machine, which has answered them by then.
    still.server = Some(nfsd::rest::Rest::begin(&mut still.in_the_way)?);
    steps::end("NFS server at rest");
    let rest = still.files.insert(rest::begin_after(starts)?);
    steps::end("files at rest");
    // Swap may have a page on its way there, which stays where it is then.
    still.disks = Some(zram::record::Held::begin()?);
    still.clock = Some(wall::hold());
    let quiet = still.network.insert(quiet_network()?);
    steps::end("network at rest");
    let network = inet::record::recorded(quiet.since());
    let everybody = Everybody::at_rest(freeze, current.task())?;
    let mounts = fs::vfs().mounts();
    let (on_disks, lowers) = (rest.take_parts(), rest.take_lowers());
    let programs = process::leave::programs(everybody, changed, mounts, on_disks, lowers)?;
    steps::end("programs recorded");
    let all = with_the_rest(programs, network)?;
    steps::end("network recorded");
    Ok(all)
}

/// Has all programs rest, the `carriers` of packets after all others. `EBUSY` if
/// they do not get there, with a line for each `in_the_way` if servers of FUSE
/// are the reason. Never inlined, for the same reason as [`with_the_rest`].
#[inline(never)]
fn have_programs_rest(still: &mut Still, carriers: &[Arc<Process>]) -> Result<(), Errno> {
    let mut is_second = false;
    loop {
        // The first server may come once the first try has begun.
        if still.gate.is_none() {
            still.gate = Gate::close();
        }
        if let Some(gate) = &still.gate {
            gate.drain(&mut still.in_the_way)?;
        }
        let tried = try_to_rest(still, carriers);
        if tried != Err(Errno::EDEADLK) {
            return tried;
        }
        if is_second {
            still.in_the_way.push_str(&gate::who_owes());
            return Err(Errno::EBUSY);
        }
        // Somebody was between two requests of a call when the servers had
        // nothing to do, or came to a page from within the kernel.
        still.programs = None;
        still.servers = None;
        log!(
            Info,
            "Epitaph has its programs go on, for a server of FUSE that got something to do"
        );
        is_second = true;
    }
}

/// `EDEADLK` if a server of FUSE has something to do once programs rest.
fn try_to_rest(still: &mut Still, carriers: &[Arc<Process>]) -> Result<(), Errno> {
    let current = process::current();
    still.held_from = Some(time::now());
    steps::begin();
    // Everybody else sees to that before a rest.
    if !process::rest::finish_transfers(current.thread(), &|| false) {
        return Err(Errno::EINTR);
    }
    let freeze = Freeze::begin_before(carriers, current.task())?;
    let freeze = still.programs.insert(freeze);
    if !carriers.is_empty() {
        let us = freeze.lasts().as_micros();
        let count = carriers.len();
        log!(
            Info,
            "Epitaph has its programs at rest after {us} us, but for {count} that carry packets"
        );
        // A server may be behind them, and nobody who rests gives it more to do.
        still.servers = Some(nfs::Rest::begin(&mut still.in_the_way)?);
        freeze.have_all_rest(current.task())?;
    }
    match gate::are_done() {
        true => Ok(()),
        false => Err(Errno::EDEADLK),
    }
}

/// Adds to `programs` what is not theirs, such as the interfaces. Never inlined,
/// so that nothing of it lies on the stack while the programs are recorded,
/// which goes deep.
#[inline(never)]
fn with_the_rest(programs: Holding, network: Network) -> Result<Holding, Errno> {
    let connections = &programs.record().tcp_connections;
    let bytes = connections.iter().flat_map(TcpConnection::queues);
    log!(
        Info,
        "Epitaph leaves {} connections of TCP with {} bytes, and {} closed ones",
        connections.len(),
        bytes.map(u64::from).sum::<u64>(),
        programs.record().tcp_closed.len()
    );
    let mut programs = programs.with_network(network);
    let nets = numbered(programs.record())?;
    for (number, net) in &nets {
        let number = *number;
        programs = programs.with_net(net_namespace(net, number, &nets)?)?;
        let interfaces = config::record::recorded(net, number)?;
        let paths = config::record::routes::recorded(net, number)?;
        let devices = tun::record::recorded(net, number)?;
        programs = programs.with_interfaces(interfaces, devices, paths)?;
        programs = programs.with_made(made::recorded(net, number, &nets)?)?;
        let number_in = |net: &Net| number_of(net, &nets).ok_or(Errno::EAGAIN);
        let tunnels = wireguard::record::recorded(net, number, number_in)?;
        programs = programs.with_tunnels(number, tunnels)?;
        programs = programs.with_queues(number, qdisc::record::recorded(net, number)?)?;
        programs = programs.with_groups(inet::multicast::record::recorded(net, number)?)?;
        programs = programs.with_filter(inet::netfilter::record::recorded(net, number)?)?;
    }
    programs.with_payers()?.with_log()
}

/// The number in the record of `net`, unless it does not go on. `nets` are all
/// with their numbers, the initial one first and the others by their inodes.
pub fn number_of(net: &Net, nets: &[(u32, NetNs)]) -> Option<u32> {
    let inode = |net: &Net| (!net.is_initial()).then_some(net.origin.inode);
    let at = nets.binary_search_by_key(&inode(net), |(_, net)| inode(net));
    at.ok().map(|at| nets[at].0)
}

/// What `net`, which has this `number`, has besides what is with its
/// interfaces. `nets` are as in [`number_of`].
fn net_namespace(net: &Net, number: u32, nets: &[(u32, NetNs)]) -> Result<NetNamespace, Errno> {
    let known = net.try_numbered()?;
    let mut others = list_of(known.len())?;
    for (name, other) in known {
        let net = number_of(&other, nets).ok_or(Errno::EAGAIN)?;
        others.push(KnownNet { number: name, net });
    }
    Ok(NetNamespace {
        net: number,
        others,
        // The caller has those of the first one.
        settings: match net.is_initial() {
            true => Vec::new(),
            false => settings::changed(net)?,
        },
    })
}

/// All network namespaces with their numbers in `record`, in the order of
/// these.
fn numbered(record: &Record) -> Result<Vec<(u32, NetNs)>, Errno> {
    let mut left = record.namespaces.iter();
    let mut left = left.by_ref().filter(|own| own.kind == Kind::Net);
    let all = namespace::net::all()?;
    let mut numbered = list_of(all.len())?;
    for net in all {
        // Both are in the order of their inodes.
        let number = match net.is_initial() {
            true => Some(INITIAL),
            false => left
                .next()
                .filter(|own| own.inode == net.origin.inode)
                .map(|own| own.number),
        };
        let number = number.ok_or_else(|| refused(&"a network namespace without a number"))?;
        numbered.push((number, net));
    }
    Ok(numbered)
}

/// Fails with `EBUSY` if the network does not come to rest.
fn quiet_network() -> Result<Quiet, Errno> {
    let from = time::now();
    let quiet = Quiet::begin().map_err(|why| {
        log!(Error, "Epitaph cannot leave its programs: {why}");
        Errno::EBUSY
    })?;
    let us = time::now().saturating_duration_since(from).as_micros();
    log!(Info, "Epitaph has its network at rest after {us} us");
    Ok(quiet)
}

/// The settings that somebody changed. Fails with `EBUSY` if something stands
/// `in_the_way` of the next kernel, which has said what it `takes`. The lines
/// about the packet filter are there already.
fn look_around(takes: &Takes, in_the_way: &mut String) -> Result<Vec<Setting>, Errno> {
    *in_the_way += &process::survey::report_without_filter()?;
    *in_the_way += &zram::record::in_the_way(&takes.sections)?;
    let changed = settings::changed(&Net::INITIAL)?;
    let is_unknown = |setting: &&Setting| !has_setting(&takes.settings, &setting.path.0);
    let mut look = |changed: &[Setting]| {
        for setting in changed.iter().filter(is_unknown) {
            let path = setting.path.0.escape_ascii();
            *in_the_way += &format!("the next kernel has no /proc/sys/{path}\n");
        }
    };
    look(&changed);
    for net in &namespace::net::all()?[1..] {
        look(&settings::changed(net)?);
    }
    match in_the_way.is_empty() {
        true => Ok(changed),
        false => Err(Errno::EBUSY),
    }
}

/// The firmware started this kernel on the boot CPU, and the next one must
/// run on it as well: on `x86_64` the signal that starts any other CPU has
/// this one start the firmware.
fn move_to_boot_cpu() {
    sched::set_affinity(&sched::current(), CpuSet(1));
    while percpu::this().id != 0 {
        sched::yield_now();
    }
}

fn reset_instead(why: impl core::fmt::Display) -> ! {
    console::print_unlocked(format_args!(
        "Epitaph cannot start the next kernel, and resets: {why}\n"
    ));
    power::reset()
}
