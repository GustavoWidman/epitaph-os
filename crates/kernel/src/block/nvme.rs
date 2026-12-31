//! NVMe controllers over PCI, and their namespaces as disks.
//!
//! The controller gets one I/O queue pair per CPU, up to what it grants
//! and has interrupts for, each interrupting the CPU that submits on it.
//! A command names its memory by page: the caller's own frames, through a
//! list the queue keeps for each slot when there are more than two. Admin
//! commands are rare and wait for their completion by polling, so they
//! work while interrupts may be what is broken.
//!
//! A controller without memory of its own may ask for some of the machine's.
//! It has that until it is shut down, and a reset ends its accesses too.
//!
//! A command that never ends has the watchdog reset the controller, which
//! stops all of its memory accesses, set it up again and send what was in
//! flight once more. A controller that does not come back fails every
//! request from then on.

use alloc::{boxed::Box, collections::VecDeque, format, string::String, sync::Arc, vec::Vec};
use core::{
    ptr::NonNull,
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
    time::Duration,
};

use nvme::{
    host::{self, Block},
    Capabilities, Command, Completion, HostMemory, Identify, Names, Pair,
};
use spin::Once;

mod heat;
mod ioctl;
#[cfg(feature = "ktest")]
pub(crate) mod simulated;

use super::{
    watchdog::{self, Watched},
    Disk, Driver, Features, Kind, Limits, Op, Request, SECTOR_SIZE,
};
use crate::{
    cmdline,
    device::{self, poll, Device, What},
    dma::Shared,
    irq::Handler,
    kprintln, log,
    mm::{
        frame::{self, Purpose},
        PhysAddr,
    },
    mmio::Registers,
    pci::Function,
    percpu,
    sync::{IrqSpinLock, Mutex},
    time,
    virtio_pci::bus_address,
};

/// The PCI class of the controllers: mass storage, non-volatile memory, with
/// the NVMe interface.
pub const CLASS: u32 = 0x01_0802;

const CAP: usize = 0x00;
const CC: usize = 0x14;
const CSTS: usize = 0x1c;
const AQA: usize = 0x24;
const ASQ: usize = 0x28;
const ACQ: usize = 0x30;
const DOORBELLS: usize = 0x1000;

const CC_ENABLE: u32 = 1;
/// 64-byte submission and 16-byte completion entries; the NVM command set,
/// 4 KiB pages and round robin are all zero.
const CC_ENTRY_SIZES: u32 = 6 << 16 | 4 << 20;
const CC_SHUTDOWN: u32 = 1 << 14;
const CSTS_READY: u32 = 1;
const CSTS_FATAL: u32 = 1 << 1;
const CSTS_SHUTDOWN: u32 = 0b11 << 2;
const CSTS_SHUTDOWN_DONE: u32 = 0b10 << 2;
/// What the registers of a controller read as that was unplugged.
const GONE: u32 = u32::MAX;

const ADMIN_ENTRIES: u16 = 32;
/// The largest read or write, in sectors: 512 KiB.
const MAX_SECTORS: u64 = 1024;
/// The pages such a request spans beside its first, when it starts inside
/// one: what a [`PageList`] holds.
const LIST_ENTRIES: usize = (MAX_SECTORS * SECTOR_SIZE / nvme::PAGE) as usize;
/// How often a command that failed or timed out is sent again.
const RETRIES: u8 = 5;
/// How long an admin command may take.
const ADMIN_TIMEOUT: Duration = Duration::from_secs(60);
/// How long the controller may take to shut down when it does not say, and
/// commands in flight to end before it is asked to.
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);
/// The most that a controller may say it needs, as on Linux.
const LONGEST_SHUTDOWN: Duration = Duration::from_secs(60);
const DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

/// The most that a controller is lent, in MiB, as on Linux.
const HOST_MEMORY_OPTION: &str = "nvme.max_host_mem_size_mb";
const HOST_MEMORY_MIB: u32 = 128;
/// One part in so many of the free memory is the most, too.
const HOST_MEMORY_SHARE: u64 = 4;

static CONTROLLERS: AtomicU32 = AtomicU32::new(0);

/// Pages a command's memory lies in. A list of [`LIST_ENTRIES`] aligned to
/// its size lies in one page itself, as the controller asks.
#[repr(C, align(1024))]
struct PageList([u64; LIST_ENTRIES]);

/// A request on its way through a queue.
struct Io {
    namespace: u32,
    /// The namespace's logical block is `SECTOR_SIZE << block_shift` bytes.
    block_shift: u32,
    request: Request,
    tries: u8,
    /// When it was last sent, as the watchdog counts.
    sent: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Live,
    /// Requests wait: the controller is being reset or is shut down.
    Stopped,
    /// The controller is gone: requests fail.
    Dead,
}

struct Queue {
    pair: Pair,
    /// Where the controller finds the two queues.
    memory: [u64; 2],
    /// What each slot of the pair carries.
    in_flight: Vec<Option<Io>>,
    lists: Vec<Option<Box<PageList>>>,
    waiting: VecDeque<Io>,
    state: State,
}

/// The admin queue, and the page that commands fill.
struct Admin {
    pair: Pair,
    memory: [u64; 2],
    page: Shared,
    lent: Option<Lent>,
}

/// Memory for the controller's own tables, which it reads and writes whenever
/// it likes. Once this goes, the memory is for others.
struct Lent {
    blocks: Vec<Block>,
    list: Shared,
}

struct Controller {
    function: Function,
    index: u32,
    registers: Registers,
    doorbells: Registers,
    capabilities: Capabilities,
    admin: Mutex<Admin>,
    /// Queue `n` here is the controller's queue `n + 1`.
    queues: Once<Vec<IrqSpinLock<Queue>>>,
    shutdown: Once<Duration>,
    is_shut_down: AtomicBool,
}

/// The disk driver of one namespace.
struct Namespace {
    controller: Arc<Controller>,
    id: u32,
    block_shift: u32,
}

/// Brings up the controller `function` and adds its namespaces as disks.
pub fn probe(device: &Arc<Device>, function: Function) -> Result<(), &'static str> {
    function.enable();
    let registers = function.registers(0, 0, DOORBELLS)?;
    let capabilities = Capabilities(registers.read(CAP));
    if !capabilities.usable() {
        return Err("no NVM command set with 4 KiB pages");
    }
    device::found(&function, registers.read::<u32>(CC) & CC_ENABLE != 0);
    let cpus: Vec<usize> = percpu::online().iter().collect();
    let wanted = cpus.len().min(function.vectors());
    if wanted == 0 {
        return Err("no interrupts by message");
    }
    // The admin queue's doorbells come first.
    let doorbells = function.registers(
        0,
        DOORBELLS as u64,
        2 * (wanted + 1) * capabilities.doorbell_stride(),
    )?;
    let (pair, memory) = allocate_pair(ADMIN_ENTRIES.min(entries(capabilities)))?;
    let controller = Arc::new(Controller {
        function,
        index: CONTROLLERS.fetch_add(1, Ordering::Relaxed),
        registers,
        doorbells,
        capabilities,
        admin: Mutex::new(Admin {
            pair,
            memory,
            page: Shared::new(nvme::PAGE as usize)?,
            lent: None,
        }),
        queues: Once::new(),
        shutdown: Once::new(),
        is_shut_down: AtomicBool::new(false),
    });
    let targets = (0..wanted)
        .map(|queue| {
            let controller = controller.clone();
            let handler: Handler = Box::new(move || controller.interrupt(queue));
            (cpus[queue], handler)
        })
        .collect();
    controller.function.interrupt(targets)?;

    let mut admin = controller.admin.lock();
    controller.enable(&mut admin)?;
    controller.command(&mut admin, |page| {
        Command::identify(Identify::Controller, page)
    })?;
    let limits = nvme::controller(&admin.page());
    let name = format!("nvme{}", controller.index);
    let identity = nvme::Identity::read(&admin.page());
    let on = device::add(Some(device), name, What::Nvme(identity.clone()));
    let shutdown = Duration::from_millis(u64::from(limits.shutdown_ms));
    controller
        .shutdown
        .call_once(|| shutdown.clamp(SHUTDOWN_TIMEOUT, LONGEST_SHUTDOWN));
    let granted = controller.command(&mut admin, |_| Command::set_queue_count(wanted as u16))?;
    let count = wanted.min(nvme::granted_queues(granted) as usize);
    let queues = (0..count)
        .map(|_| Queue::new(entries(capabilities)).map(IrqSpinLock::new))
        .collect::<Result<Vec<_>, _>>()?;
    let queues = controller.queues.call_once(|| queues);
    controller.create_queues(&mut admin, queues)?;
    if limits.host_memory.preferred != 0 {
        admin.lent = Lent::new(&limits.host_memory);
        controller.lend(&mut admin, false)?;
    }
    watchdog::watch(controller.clone());

    #[cfg(feature = "ktest")]
    simulated::FOUND.lock().replace(controller.clone());

    let mut found = Vec::new();
    let listed = controller.list_namespaces(&mut admin, &identity, &mut found);
    // A new disk is read for its partitions. If the controller loses such a
    // read, its reset takes this lock.
    drop(admin);
    heat::watch(&on, &controller, &limits);
    for (name, namespace) in found {
        add_namespace(&on, &controller, &limits, name, &namespace);
    }
    listed
}

/// Has the controller reach no memory, once its disks are shut down.
pub fn stop(function: &Function, how: super::Shutdown) -> Result<(), &'static str> {
    if how != super::Shutdown::NextKernel {
        return Ok(());
    }
    let registers = function.registers(0, 0, DOORBELLS)?;
    disable(&registers, Capabilities(registers.read(CAP)))
}

fn disable(registers: &Registers, capabilities: Capabilities) -> Result<(), &'static str> {
    registers.write(CC, registers.read::<u32>(CC) & !CC_ENABLE);
    wait_for(registers, ready_timeout(capabilities), |status| {
        status & CSTS_READY == 0
    })
    .map(drop)
    .ok_or("the controller does not stop")
}

/// Waits until `done` holds of a controller's status, and returns that. `None`
/// if it takes longer than `limit`, or at once if the controller is gone.
fn wait_for(registers: &Registers, limit: Duration, done: impl Fn(u32) -> bool) -> Option<u32> {
    let mut status = GONE;
    let ended = poll(limit, || {
        status = registers.read(CSTS);
        status == GONE || done(status)
    });
    Some(status).filter(|&status| ended && status != GONE)
}

fn ready_timeout(capabilities: Capabilities) -> Duration {
    // A controller that says 0 gets a moment all the same.
    Duration::from_millis(capabilities.ready_timeout_ms().max(500))
}

/// The entries of an I/O queue pair.
fn entries(capabilities: Capabilities) -> u16 {
    capabilities
        .max_entries()
        .clamp(2, u32::from(Pair::MAX_ENTRIES)) as u16
}

/// What a namespace goes by: its place among those of its controller, its
/// number there, and a name that no other namespace has.
struct NamespaceName {
    ordinal: u32,
    id: u32,
    wwid: String,
}

/// Adds the namespace `found`, of the controller that is the device `on`.
fn add_namespace(
    on: &Arc<Device>,
    controller: &Arc<Controller>,
    limits: &nvme::Controller,
    name: NamespaceName,
    found: &nvme::Namespace,
) {
    let block_shift = found.block_shift - SECTOR_SIZE.trailing_zeros();
    let block = 1u32 << found.block_shift;
    // A power cut must not tear what the disk calls its physical block.
    let atomic = found.atomic_blocks.unwrap_or(limits.atomic_blocks);
    let physical_blocks = found.preferred_write.min(atomic);
    let transfer = limits.max_transfer.unwrap_or(u64::MAX) / SECTOR_SIZE;
    let disk = Disk {
        name: Default::default(),
        sectors: found.blocks << block_shift,
        sector_size: block,
        physical_sector_size: block.saturating_mul(physical_blocks),
        features: Features {
            read_only: found.write_protected,
            flush: limits.write_cache,
            fua: limits.write_cache,
            discard: limits.deallocate,
            write_zeroes: false,
            rotational: false,
        },
        limits: Limits {
            max_segments: LIST_ENTRIES,
            max_segment_bytes: u32::MAX,
            max_sectors: MAX_SECTORS.min(transfer),
            whole_pages: true,
            max_discard_sectors: u64::from(u32::MAX) << block_shift,
            max_write_zeroes_sectors: 0,
            discard_granularity: block,
        },
        driver: crate::block::Backend::Hardware(Arc::new(Namespace {
            controller: controller.clone(),
            id: name.id,
            block_shift,
        })),
        stats: Default::default(),
        sequence: 0,
        index: None,
        origin: None,
        users: Default::default(),
        ahead: Default::default(),
        wwid: Some(name.wwid),
        namespace: Some(name.id),
    };
    let kind = Kind::Nvme {
        controller: controller.index,
        namespace: name.ordinal,
    };
    super::add_disk(on, kind, disk);
}

/// A queue pair of `entries` entries, and the bus addresses of its halves.
fn allocate_pair(entries: u16) -> Result<(Pair, [u64; 2]), &'static str> {
    let mut halves = [NonNull::dangling(); 2];
    let mut memory = [0; 2];
    for (half, bytes) in Pair::bytes(entries).into_iter().enumerate() {
        let order = bytes
            .div_ceil(nvme::PAGE as usize)
            .next_power_of_two()
            .trailing_zeros() as usize;
        let frames = frame::alloc_zeroed_frames(order).ok_or("out of memory for a queue")?;
        memory[half] = frames.as_u64();
        halves[half] = NonNull::new(frames.to_virt().as_ptr()).ok_or("a queue at address 0")?;
    }
    // SAFETY: the frames are this pair's for good, as long as it asks.
    let pair = unsafe { Pair::new(entries, halves[0], halves[1]) };
    Ok((pair, memory))
}

impl Lent {
    /// What there is right now for a controller that asks for `wanted`, if it
    /// can do something with that. Nothing else has to go for it.
    fn new(wanted: &HostMemory) -> Option<Lent> {
        let most = cmdline::value(HOST_MEMORY_OPTION)
            .and_then(|most| most.parse::<u32>().ok())
            .unwrap_or(HOST_MEMORY_MIB);
        let most = (u64::from(most) << 20) / nvme::PAGE;
        let most = most.min(frame::free_pages() as u64 / HOST_MEMORY_SHARE);
        let list = Shared::new(nvme::PAGE as usize).ok()?;
        // The controller expects nothing in it.
        let take = |order| frame::alloc_block_once(order, Purpose::Program);
        let blocks = wanted.gather(most, frame::MAX_ORDER, |order| Some(take(order)?.as_u64()));
        for (index, word) in blocks.iter().flat_map(Block::entry).enumerate() {
            list.store(8 * index, word);
        }
        let lent = Lent { blocks, list };
        wanted.suffices(&lent.blocks).then_some(lent)
    }
}

impl Drop for Lent {
    fn drop(&mut self) {
        for block in &self.blocks {
            frame::free_frames(PhysAddr::new(block.address), block.order);
        }
    }
}

impl Admin {
    /// What the last command returned.
    fn page(&self) -> Box<[u8; 4096]> {
        let mut page = Box::new([0; 4096]);
        self.page.read(0, &mut *page);
        page
    }
}

impl Controller {
    fn read(&self, register: usize) -> u32 {
        self.registers.read(register)
    }

    fn write(&self, register: usize, value: u32) {
        self.registers.write(register, value);
    }

    /// Tells the controller the new tail of submission queue `queue`.
    fn ring_submission(&self, queue: usize, tail: u16) {
        self.ring(2 * queue, tail);
    }

    /// Tells the controller how far completion queue `queue` was read.
    fn ring_completion(&self, queue: usize, head: u16) {
        self.ring(2 * queue + 1, head);
    }

    fn ring(&self, doorbell: usize, value: u16) {
        let offset = doorbell * self.capabilities.doorbell_stride();
        self.doorbells.write(offset, u32::from(value));
    }

    fn ready_timeout(&self) -> Duration {
        ready_timeout(self.capabilities)
    }

    fn shutdown_timeout(&self) -> Duration {
        let said = self.shutdown.get().copied();
        said.unwrap_or(SHUTDOWN_TIMEOUT)
    }

    fn wait_for(&self, limit: Duration, done: impl Fn(u32) -> bool) -> Option<u32> {
        wait_for(&self.registers, limit, done)
    }

    /// Stops the controller, which then reaches no memory.
    fn disable(&self) -> Result<(), &'static str> {
        disable(&self.registers, self.capabilities)
    }

    /// Resets the controller and starts it with an empty admin queue.
    fn enable(&self, admin: &mut Admin) -> Result<(), &'static str> {
        self.disable()?;
        admin.pair.reset();
        let last = u32::from(admin.pair.size() - 1);
        self.write(AQA, last << 16 | last);
        for (register, address) in [ASQ, ACQ].into_iter().zip(admin.memory) {
            self.write(register, address as u32);
            self.write(register + 4, (address >> 32) as u32);
        }
        self.write(CC, CC_ENTRY_SIZES | CC_ENABLE);
        let status = self.wait_for(self.ready_timeout(), |status| {
            status & (CSTS_READY | CSTS_FATAL) != 0
        });
        match status {
            Some(status) if status & CSTS_FATAL == 0 => Ok(()),
            _ => Err("the controller does not start"),
        }
    }

    /// Runs the admin command `make` gives, which may have the controller
    /// fill the page it is given, and returns the command's result.
    fn command(
        &self,
        admin: &mut Admin,
        make: impl FnOnce(u64) -> Command,
    ) -> Result<u32, &'static str> {
        let done = self.ask(admin, ADMIN_TIMEOUT, make)?;
        match done.status {
            0 => Ok(done.result),
            _ => Err("an admin command failed"),
        }
    }

    /// Like [`Controller::command`], but for how the command ended, and gives
    /// up after `limit`.
    fn ask(
        &self,
        admin: &mut Admin,
        limit: Duration,
        make: impl FnOnce(u64) -> Command,
    ) -> Result<Completion, &'static str> {
        let command = make(admin.page.address(0));
        admin
            .pair
            .submit(command)
            .ok_or("the admin queue is full")?;
        self.ring_submission(0, admin.pair.tail());
        let mut done = None;
        poll(limit, || {
            done = admin.pair.complete();
            done.is_some() || self.read(CSTS) == GONE
        });
        let done = done.ok_or("an admin command never ended")?;
        self.ring_completion(0, admin.pair.head());
        Ok(done)
    }

    /// Lends the controller the memory there is for it, which it had before its
    /// reset if `is_returned`. If it refuses, it does without.
    fn lend(&self, admin: &mut Admin, is_returned: bool) -> Result<(), &'static str> {
        let index = self.index;
        let Some(lent) = &admin.lent else {
            log!(Info, "Epitaph nvme{index}: no memory to lend it");
            return Ok(());
        };
        let command = Command::lend_memory(&lent.blocks, lent.list.address(0), is_returned);
        let (kib, count) = (4 * host::pages(&lent.blocks), lent.blocks.len());
        let done = self.ask(admin, ADMIN_TIMEOUT, |_| command)?;
        if done.status != 0 {
            admin.lent = None;
            let status = done.status;
            log!(
                Warning,
                "Epitaph nvme{index} refuses memory: status {status:#x}"
            );
        } else if !is_returned {
            log!(
                Info,
                "Epitaph nvme{index}: lent it {kib} KiB in {count} blocks"
            );
        }
        Ok(())
    }

    /// Adds the active namespaces that the driver can use to `found`, those
    /// before an error as well.
    fn list_namespaces(
        &self,
        admin: &mut Admin,
        identity: &nvme::Identity,
        found: &mut Vec<(NamespaceName, nvme::Namespace)>,
    ) -> Result<(), &'static str> {
        let mut ordinal = 0;
        let mut after = 0;
        while after < u32::MAX - 1 {
            self.command(admin, |page| {
                Command::identify(Identify::NamespacesAfter(after), page)
            })?;
            let listed = nvme::active_namespaces(&admin.page());
            let Some(&last) = listed.last() else {
                break;
            };
            if last <= after {
                return Err("a namespace list that does not count up");
            }
            after = last;
            for id in listed {
                self.command(admin, |page| {
                    Command::identify(Identify::Namespace(id), page)
                })?;
                ordinal += 1;
                let mut names = Names::read(&admin.page());
                match nvme::namespace(&admin.page()) {
                    Ok(namespace) => {
                        // An old controller does not know the command.
                        let listed = self
                            .command(admin, |page| Command::identify(Identify::NamesOf(id), page));
                        if listed.is_ok() {
                            names.add(&admin.page());
                        }
                        let wwid = names.best(identity, id);
                        found.push((NamespaceName { ordinal, id, wwid }, namespace));
                    }
                    Err(why) => log!(
                        Warning,
                        "Epitaph nvme{} ignores namespace {id}: {why}",
                        self.index
                    ),
                }
            }
        }
        Ok(())
    }

    /// Creates the I/O queues on a controller that has none and lets
    /// requests through.
    fn create_queues(
        &self,
        admin: &mut Admin,
        queues: &[IrqSpinLock<Queue>],
    ) -> Result<(), &'static str> {
        for (index, queue) in queues.iter().enumerate() {
            let (entries, [submission, completion]) = {
                let queue = queue.lock();
                (queue.pair.size(), queue.memory)
            };
            let id = index as u16 + 1;
            self.command(admin, |_| {
                Command::create_completion_queue(id, entries, completion, index as u16)
            })?;
            self.command(admin, |_| {
                Command::create_submission_queue(id, entries, submission)
            })?;
        }
        for (index, queue) in queues.iter().enumerate() {
            let mut queue = queue.lock();
            queue.state = State::Live;
            self.start(index, &mut queue);
        }
        Ok(())
    }

    fn queues(&self) -> &[IrqSpinLock<Queue>] {
        self.queues.get().map_or(&[], Vec::as_slice)
    }

    /// Sends waiting requests while the queue has slots, and rings the
    /// doorbell once for all of them.
    fn start(&self, index: usize, queue: &mut Queue) {
        let tail = queue.pair.tail();
        while queue.state == State::Live {
            let Some(slot) = queue.pair.next_slot() else {
                break;
            };
            let Some(mut io) = queue.waiting.pop_front() else {
                break;
            };
            let Some(command) = io.command(&mut queue.lists[usize::from(slot)]) else {
                // The block layer keeps requests to what a list holds.
                io.request.done.complete(false);
                continue;
            };
            io.sent = watchdog::stamp();
            queue.pair.submit(command);
            queue.in_flight[usize::from(slot)] = Some(io);
        }
        if queue.pair.tail() != tail {
            if !watchdog::loses_command() {
                self.ring_submission(index + 1, queue.pair.tail());
            }
            watchdog::sent();
        }
    }

    /// Takes the finished commands off queue `index`, refills it, and
    /// signals the requests' completions once the queue is unlocked.
    fn interrupt(&self, index: usize) {
        let Some(queue) = self.queues().get(index) else {
            return;
        };
        let mut finished = Vec::new();
        {
            let mut queue = queue.lock();
            let queue = &mut *queue;
            let head = queue.pair.head();
            while let Some(done) = queue.pair.complete() {
                let Some(mut io) = queue.in_flight[usize::from(done.slot)].take() else {
                    continue;
                };
                if done.status != 0 && !done.permanent && io.tries < RETRIES {
                    io.tries += 1;
                    queue.waiting.push_front(io);
                } else {
                    finished.push((io, done.status));
                }
            }
            if queue.pair.head() != head {
                self.ring_completion(index + 1, queue.pair.head());
            }
            self.start(index, queue);
        }
        for (io, status) in finished {
            if status != 0 {
                self.report(&io, format_args!("status {status:#x}"));
            }
            io.request.done.complete(status == 0);
        }
    }

    fn report(&self, io: &Io, why: core::fmt::Arguments) {
        log!(
            Error,
            "Epitaph nvme{}: {:?} of {} sectors at {} in namespace {} failed: {why}",
            self.index,
            io.request.op,
            io.request.sectors,
            io.request.sector,
            io.namespace,
        );
    }

    /// Resets the controller and sends again what was in flight, but for
    /// the commands `expired` holds of that have had all their tries.
    fn reset(&self, admin: &mut Admin, expired: &dyn Fn(u32) -> bool) {
        if self.is_shut_down.load(Ordering::Acquire) {
            return;
        }
        for queue in self.queues() {
            queue.lock().state = State::Stopped;
        }
        if self.disable().is_err() {
            // It may still write to memory that requests are about to give
            // back, unless the bus keeps it from doing so.
            self.function.disable_bus_master();
            return self.give_up("the controller does not stop");
        }
        let mut failed = Vec::new();
        for queue in self.queues() {
            let mut queue = queue.lock();
            let queue = &mut *queue;
            for mut io in queue.in_flight.iter_mut().filter_map(Option::take) {
                let late = expired(io.sent);
                io.tries += u8::from(late);
                match late && io.tries > RETRIES {
                    true => failed.push(io),
                    false => queue.waiting.push_front(io),
                }
            }
            queue.pair.reset();
        }
        for io in failed {
            self.report(&io, format_args!("no answer"));
            io.request.done.complete(false);
        }
        if let Err(why) = self.restart(admin) {
            if self.disable().is_ok() {
                admin.lent = None;
            }
            self.give_up(why);
        }
    }

    fn restart(&self, admin: &mut Admin) -> Result<(), &'static str> {
        let queues = self.queues();
        self.enable(admin)?;
        let granted = self.command(admin, |_| Command::set_queue_count(queues.len() as u16))?;
        if (nvme::granted_queues(granted) as usize) < queues.len() {
            return Err("the controller grants fewer queues than before");
        }
        self.create_queues(admin, queues)?;
        match admin.lent {
            Some(_) => self.lend(admin, true),
            None => Ok(()),
        }
    }

    /// Fails every request there is and every one to come.
    fn give_up(&self, why: &str) {
        log!(Critical, "Epitaph nvme{} is gone: {why}", self.index);
        for queue in self.queues() {
            let failed: Vec<Io> = {
                let mut queue = queue.lock();
                let queue = &mut *queue;
                queue.state = State::Dead;
                let in_flight = queue.in_flight.iter_mut().filter_map(Option::take);
                in_flight.chain(queue.waiting.drain(..)).collect()
            };
            for io in failed {
                io.request.done.complete(false);
            }
        }
    }
}

impl Watched for Controller {
    fn check(&self, expired: &dyn Fn(u32) -> bool) -> bool {
        let mut late = false;
        for (index, queue) in self.queues().iter().enumerate() {
            late |= watchdog::finds_expired(
                &format_args!("nvme{} queue {index}", self.index),
                expired,
                &|sent| queue.lock().has(sent),
                &|| self.interrupt(index),
            );
        }
        if late {
            log!(
                Warning,
                "Epitaph nvme{}: a command timed out; resetting",
                self.index
            );
            self.reset(&mut self.admin.lock(), expired);
        }
        self.queues()
            .iter()
            .any(|queue| queue.lock().has(&|_| true))
    }
}

impl Queue {
    fn new(entries: u16) -> Result<Queue, &'static str> {
        let (pair, memory) = allocate_pair(entries)?;
        Ok(Queue {
            pair,
            memory,
            in_flight: (0..entries).map(|_| None).collect(),
            lists: (0..entries).map(|_| None).collect(),
            waiting: VecDeque::new(),
            state: State::Stopped,
        })
    }

    /// Whether a command is in flight that was sent at such a time.
    fn has(&self, sent: &dyn Fn(u32) -> bool) -> bool {
        self.in_flight.iter().flatten().any(|io| sent(io.sent))
    }
}

impl Io {
    /// The command that carries the request out, with `list` made and
    /// filled if it needs one.
    fn command(&self, list: &mut Option<Box<PageList>>) -> Option<Command> {
        let request = &self.request;
        let block = request.sector >> self.block_shift;
        let blocks = request.sectors >> self.block_shift;
        let command = match request.op {
            Op::Read => Command::read(self.namespace, block, blocks as u16),
            Op::Write => Command::write(self.namespace, block, blocks as u16, request.fua),
            Op::Flush => return Some(Command::flush(self.namespace)),
            Op::Discard => {
                let list = list.get_or_insert_with(PageList::boxed);
                list.0[..2].copy_from_slice(&nvme::dataset_range(block, blocks as u32));
                let memory = [bus_address(list.0.as_ptr()), 0];
                return Some(Command::deallocate(self.namespace).with_memory(memory));
            }
            Op::WriteZeroes => return None,
        };
        let pieces = || request.segments.iter().map(|s| (s.phys, s.len));
        // Two pages at most need no list.
        let memory = nvme::describe(pieces(), &mut [0], 0).or_else(|| {
            let list = list.get_or_insert_with(PageList::boxed);
            let at = bus_address(list.0.as_ptr());
            nvme::describe(pieces(), &mut list.0, at)
        })?;
        Some(command.with_memory(memory))
    }
}

impl PageList {
    fn boxed() -> Box<PageList> {
        Box::new(PageList([0; LIST_ENTRIES]))
    }
}

impl Driver for Namespace {
    fn submit(&self, requests: Vec<Request>) {
        let controller = &self.controller;
        let queues = controller.queues();
        let index = percpu::this().id % queues.len();
        {
            let mut queue = queues[index].lock();
            if queue.state != State::Dead {
                queue.waiting.extend(requests.into_iter().map(|request| Io {
                    namespace: self.id,
                    block_shift: self.block_shift,
                    request,
                    tries: 0,
                    sent: 0,
                }));
                return controller.start(index, &mut queue);
            }
        }
        for request in requests {
            request.done.complete(false);
        }
    }

    fn ioctl(&self, _device: &super::BlockDevice, cmd: u32, arg: u64) -> Result<u64, abi::Errno> {
        self.control(cmd, arg)
    }

    fn shutdown_limit(&self, _how: super::Shutdown) -> Duration {
        DRAIN_TIMEOUT + self.controller.shutdown_timeout()
    }

    fn shut_down(&self, _how: super::Shutdown) {
        let controller = &self.controller;
        let mut admin = controller.admin.lock();
        if controller.is_shut_down.swap(true, Ordering::AcqRel) {
            return;
        }
        let idle = || {
            controller.queues().iter().all(|queue| {
                let mut queue = queue.lock();
                queue.state = State::Stopped;
                queue.in_flight.iter().all(Option::is_none)
            })
        };
        poll(DRAIN_TIMEOUT, idle);
        let limit = controller.shutdown_timeout();
        let start = time::now();
        if admin.lent.is_some() {
            let done = controller.ask(&mut admin, limit, |_| Command::take_memory_back());
            // It keeps memory that it may still write to.
            if done.is_ok_and(|done| done.status == 0) {
                admin.lent = None;
            }
        }
        let limit = limit.saturating_sub(time::now().saturating_duration_since(start));
        controller.write(CC, controller.read(CC) | CC_SHUTDOWN);
        let done =
            controller.wait_for(limit, |status| status & CSTS_SHUTDOWN == CSTS_SHUTDOWN_DONE);
        match done {
            Some(_) => kprintln!("Epitaph nvme{} shut down", controller.index),
            None => log!(
                Warning,
                "Epitaph nvme{} did not shut down in time",
                controller.index
            ),
        }
    }
}
