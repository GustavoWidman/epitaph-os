//! What this kernel leaves to the next one of its programs, in memory that is
//! this value's own: the record, a bitmap of the frames that the next kernel
//! must not touch before it has read the record, and the page that leads to
//! both.
//!
//! A frame has its bit because an owner here names it: the record its
//! programs' pages, and this value the pages that itself is in. What this
//! kernel has besides is nothing to the next one. **So it does not matter
//! what the allocator does between now and the start of the next kernel**:
//! each frame with a bit has a reference that keeps it.

use alloc::{boxed::Box, sync::Arc, vec::Vec};
use core::{mem, ops::Range};

use abi::Errno;
use epitaph_boot::{
    elf::Machine, map, memory_type_is_loaded, UEFI_MEMORY_TYPE_CONVENTIONAL as ANY,
};
use handover::{
    bitmap, copied_frames,
    page::{self, Handover, Piece, Place, LISTED},
    parts::{
        DiskKind, Interface, Interfaces, KeptResult, NetNamespace, Network, Payer, Run, RunMarks,
        TunDevice, INSTRUCTION_BYTES,
    },
    section::{Sink, Sum},
    sort_by_key, Costs, Record, Surroundings, Why,
};

use super::{
    kept::{frames_of, Kept},
    memory::{join, list_of, push, Memory, Supply},
    steps,
};
#[cfg(feature = "handover")]
use crate::cmdline;
use crate::{
    cgroup,
    fs::nfsd,
    inet::{multicast, netfilter},
    log,
    mm::{self, frame, left, stack::TASK_STACK_PAGES, user, PhysAddr, PAGE_SIZE, USER_END},
    namespace::NetNs,
    native,
    netdev::{config::record::routes::Paths, made::Made, qdisc, wireguard},
    percpu,
    process::{arrive, Mm},
    sched::reschedule_if_needed,
    uring,
};

const PAGE: u64 = PAGE_SIZE as u64;
const WORD: usize = size_of::<u64>();

/// How many times the length of the record the next kernel needs for what it
/// reads there. The pages take a seventh more than their bytes, and a large
/// block may be twice as long as what is in it.
const READING: u64 = 3;

/// What it takes for each thing on a machine with one CPU.
const COSTS: Costs = Costs {
    once: 64 * PAGE,
    // The stack, and what the kernel and the CPU keep of the thread.
    thread: THREAD,
    process: 16 * PAGE,
    mapping: 256,
    file: 1024,
    // With the first node of each tree in there.
    locked: 2048,
    lock: 96,
    object: 512,
    terminal: 2048,
    // Its place in a list, which may be twice as long, and the shortest block.
    line: 96,
    // Its keyboard, and its three devices with their names.
    screen: 4 * PAGE,
    // Its place in a list, which may be twice as long.
    screen_line: 2 * size_of::<Vec<screen::Cell>>() as u64,
    // The block of a line may be twice as long.
    cell: 2 * size_of::<screen::Cell>() as u64,
    // Itself, who waits for it, and its place at a port, whose list may be
    // twice as long.
    socket: 2560,
    // Its places in the table and in the queue of a listener, its pair, and
    // the memory of what it has under way that is not in a list of its own.
    connection: 1536,
    // The same without a socket, and the time of its end.
    closed_connection: 512,
    // Its place in a list, which may be twice as long.
    sent: 48,
    buffer: 64,
    buffer_byte: 1,
    // Its place in the list, which may be twice as long.
    pipe_page: PAGE + 32,
    // With its place in the epoll, at the file, and among those who wait.
    interest: 512,
    // With its memory's lists of what each CPU fills.
    native_queue: 4096,
    // Its header, and its place in lists that may be twice as long.
    block: 192,
    // The same, and its number among those that are free.
    place: 2 * (native::queue::PLACE_BYTES + size_of::<u32>()) as u64,
    // Its bell.
    served: 256,
    // They are in one block, which may be twice as long.
    queue_event: 2 * size_of::<abi::native::Event>() as u64,
    // The heap has up to a quarter more room than was asked for.
    io_ring: 2 * uring::record::BYTES as u64,
    // Its place in a list, which may be twice as long.
    ring_page: 2 * size_of::<PhysAddr>() as u64,
    kept_result: 2 * size_of::<KeptResult>() as u64,
    // The same as for one of TCP.
    datagram_socket: 2560,
    // With its hook, of which there may be two lists.
    link_socket: 1536,
    // With its place in a queue that may be twice as long.
    datagram: 768,
    // With twice the room while the list of them grows.
    instruction: 32,
    unix_socket: 1024,
    // With its place in the queue and the name of who sent it.
    message: 512,
    message_file: 16,
    // The heap has blocks of a power of two pages, and small ones with up to a
    // quarter more room than was asked for.
    byte: 2,
    // With the inode that it keeps, and its share of two trees.
    watch: 1536,
    // They are in one block, which may be twice as long, and move to a larger
    // one now and then.
    event: 160,
    descriptor: 40,
    // They and the pages of files are in one block, which may be twice as
    // long.
    group: 2 * size_of::<u32>() as u64,
    // With its place among all keys, its user, and who has it.
    key: 768,
    // Its place in a tree, whose nodes may be half empty.
    link: 96,
    filter: 256,
    // As it came and as it runs, in two lists that may be twice as long.
    call_instruction: 2 * (INSTRUCTION_BYTES + bpf::Program::INSTRUCTION_SIZE) as u64,
    // With its place among all of them.
    limits: 192,
    limit: 2 * size_of::<usize>() as u64,
    // With its place in the counts of who has how many, and that of its inode.
    user_namespace: 1024,
    // They are in one block, which may be twice as long.
    extent: 24,
    namespace: 512,
    net: NetNs::BYTES as u64,
    // Each is in a tree whose nodes may be half empty, and what a file held
    // first is kept.
    net_part: 192,
    // It is in two trees, whose nodes may be half empty.
    number: 96,
    // With the list of those around it.
    landlock_layer: 512,
    // It has a page of rules for files and one of rules for ports.
    ruleset: 2 * PAGE + 512,
    // Its place in one of more such pages, which may be half empty, what keeps
    // the file, and the place of that among those of its filesystem.
    landlock_rule: 256,
    view: 256,
    // With the queues of POSIX and their directory.
    ipc: 2048,
    // With its share of the tree that has it.
    ipc_object: 1024,
    // The heap has up to a quarter more room than was asked for.
    semaphore: 16,
    semaphore_undo: 8,
    semaphore_operation: 20,
    signal: 256,
    run: 2 * size_of::<Run>() as u64,
    // A node of the tree has 7 of them, and takes 224 bytes. Those above it
    // add a fifth.
    shared_page: 48,
    table: PAGE,
    // The same, and 32 bytes that lead to the page.
    page_of_file: 80,
    inode: 1024,
    name: 256,
    attribute: 256,
    mount: 1536,
    // One on a disk has an inode as well.
    named_file: 2048,
    overlay: 4096,
    // Its mount counts as one.
    layer: 256,
    // With its place in its directory and in two lists of all files.
    overlay_file: 2048,
    // One on a disk has an inode.
    layer_file: 1536,
    // Its thread, its connection with what waits there, and its slots.
    nfs_mount: (TASK_STACK_PAGES as u64 + 3 + 32) * PAGE,
    // With its attributes, its place in two trees, and its pages' tree.
    nfs_file: 4096,
    // The table of them is of a power of two. With who has it open.
    nfs_open: 1024,
    nfs_owner: 1024,
    // Its keeper and its clerk, and the tables that they find things by.
    nfs_server: 2 * THREAD + 16 * PAGE,
    nfs_server_worker: THREAD,
    // With its places by name, which may be twice as many.
    nfs_server_client: 1024,
    nfs_server_session: 1024,
    nfs_server_slot: 128,
    // With what is known of its file.
    nfs_server_open: 1024,
    nfs_server_owner: 512,
    // With its place among those that something happens to.
    nfs_server_connection: PAGE,
    // While a table grows there are three for each.
    nfs_server_place: 3 * nfsd::PLACE_BYTES as u64,
    // With its filesystem, and its places in lists and trees.
    fuse_connection: 4096,
    // With its attributes, its place in two trees, its pages' tree and the
    // memory of its last message to the server.
    fuse_file: 4096,
    fuse_open: 1024,
    // Its place in a tree, and in a list until that is made.
    fuse_lock_owner: 128,
    // Its directory, its account, its pressure and its place in the tree, with
    // what it has for each CPU.
    control_group: 4096 + GROUP_ON_CPU,
    // Its place in the table of a CPU, which may be twice as long as it has to
    // be and comes beside the one before, and that in the list of the weights.
    group_disk: 4 * size_of::<::cgroup::io::Place>() as u64 + 32,
    // Its place in the list, which may be twice as long.
    payer: 2 * size_of::<Payer>() as u64,
    // Its file, the pages of its header that are read, and what is held.
    swap_area: 4 * PAGE,
    // Three lists have 97 bits for each, and none of them is longer than that.
    swap_slot: 13,
    swap_piece: 2 * size_of::<(u32, u64)>() as u64,
    // Each of these is short in the record. What is read of it is several times
    // as long, in a list that may be four times as long as what is in it, and in
    // a tree each may have two nodes of its own.
    address: 1024,
    // Most of it is what each of up to 64 CPUs counts, and where flows go.
    tun_device: 16 << 10,
    made_interface: 16 << 10,
    // The places for its stations, and its settings for each CPU.
    bridge: 4096 + BRIDGE_ON_CPU,
    bridge_port: 1024 + BRIDGE_PORT_ON_CPU,
    // A node of the tree may be half empty.
    bridge_station: 128,
    // The same, and the shards of its indexes.
    wireguard_device: 24 << 10,
    // Its queues, timers and handshake, and a node in three trees.
    wireguard_peer: 3 << 10,
    // Most of it is the window, and it has an index.
    wireguard_session: 2 << 10,
    // A node in two tries of the peers and in the list of its own.
    wireguard_prefix: 768,
    // Its counters, and where its flows go.
    discipline: 1 << 10,
    route: 1024,
    hop: 48,
    nexthop: 512,
    member: 384,
    rule: 1280,
    neighbor: 256,
    // With its place among all of them.
    bpf_map: 512,
    // A node of the tree, and what leads to the key and the value.
    bpf_entry: 256,
    bpf_program: 512,
    // The instruction, what it is read as and what the checks note about it.
    bpf_instruction: 128,
    // The most states that the checks keep.
    bpf_check: 8 << 20,
    bpf_programs: 1024,
    // With its places among devices, those of its table, and its names.
    made_disk: (6 << 10) + DISK_ON_CPU,
    partition: (3 << 10) + DISK_ON_CPU,
    memory_store: STREAM + (64 << 10),
    // What a list that begins has of it, and lists that may be twice as long.
    memory_frames: 4096 + 512,
    memory_frame: 16 + 8,
    other_algorithms: ZSTD,
    // Its thread, and the opening of its file.
    loop_file: THREAD + 1024,
    target: 512,
    // The pages that it always has, and its keys for every round.
    cipher: 72 * PAGE,
    ciphers: THREAD,
};

const THREAD: u64 = (TASK_STACK_PAGES as u64 + 3) * PAGE;

/// What each CPU has to make pages smaller: a table, and a page before and
/// after.
const STREAM: u64 = 24 << 10;
/// What each has for zstd besides: tables of 40 KB, most of them in blocks that
/// are longer.
const ZSTD: u64 = 56 << 10;

/// What each CPU has of a control group: the time that it used, its pressure
/// and what it counts of its memory.
const GROUP_ON_CPU: u64 = 1024;

/// What each CPU has of a bridge and of one of its ports, which may be there
/// twice while one takes the place of another.
const BRIDGE_ON_CPU: u64 = 4096;
const BRIDGE_PORT_ON_CPU: u64 = 3072;

/// What each CPU counts of the requests of a disk or of a partition.
const DISK_ON_CPU: u64 = 256;

/// What it takes for each thing here.
fn costs() -> Costs {
    let others = percpu::all().count() as u64 - 1;
    Costs {
        control_group: COSTS.control_group + others * GROUP_ON_CPU,
        bridge: COSTS.bridge + others * BRIDGE_ON_CPU,
        bridge_port: COSTS.bridge_port + others * BRIDGE_PORT_ON_CPU,
        // A thread on each.
        ciphers: COSTS.ciphers + others * THREAD,
        // All disks in memory share them.
        memory_store: COSTS.memory_store + others * STREAM,
        other_algorithms: COSTS.other_algorithms + others * ZSTD,
        made_disk: COSTS.made_disk + others * DISK_ON_CPU,
        partition: COSTS.partition + others * DISK_ON_CPU,
        ..COSTS
    }
}

/// How many pages a kernel takes to read `record`, which is `len` bytes long, and
/// to have in its tables where packets go and which do.
pub fn pages_to_read(record: &Record, len: u64) -> u64 {
    let of_network = record.bytes_for_paths(&costs()) + record.bytes_for_packets();
    (READING * len + of_network).div_ceil(PAGE)
}

/// How many pages a kernel takes to make the programs in `record`, which has
/// been read.
pub fn pages_to_make(record: &Record) -> u64 {
    // A process of the kernel's own sets them.
    let mut of_nets = record.net_namespaces.iter();
    let has_some = !record.settings.is_empty() || of_nets.any(|own| !own.settings.is_empty());
    let settings = match has_some {
        false => 0,
        true => COSTS.thread + COSTS.process,
    };
    (record.bytes_to_go_on(&costs()) + settings).div_ceil(PAGE)
}

/// What a mounted ext4 filesystem takes at most, in bytes: 128 KiB of it are
/// the checks that passed, and the rest its flusher and what it reads first. A
/// FAT volume takes less beside its table.
const FILESYSTEM: u64 = 512 << 10;
/// The same for each MiB of its disk. A group takes 20 bytes, and is as small
/// as 8 MiB.
const FOR_MIB: u64 = 4;
/// A file without a name.
const UNNAMED_FILE: u64 = 2048;
/// The number of a file on a FAT volume, whose node of the tree may be half
/// empty.
const NUMBERED_FILE: u64 = 64;
/// What a volume of Cairn has in memory of the leaves of its tree while it
/// finds its files without a name.
const LEAVES: u64 = 2 << 20;
/// The bitmaps of such a volume for each MiB of its disk.
const BITMAPS_FOR_MIB: u64 = 32;

/// How many pages a kernel takes to go on with the filesystems in `record`,
/// which has been read, and to make the disks between them.
pub fn pages_to_mount(record: &Record) -> u64 {
    let bytes = record.disk_filesystems.iter().map(|part| {
        let mib = part.len.div_ceil(1 << 20);
        let own = match part.kind(&record.cairn_volumes) {
            DiskKind::Ext4 => mib * FOR_MIB + part.unnamed.len() as u64 * UNNAMED_FILE,
            // The table is one block, which may be twice as long.
            DiskKind::Fat(fat) => 2 * u64::from(fat.table) + fat.files.len() as u64 * NUMBERED_FILE,
            // The nodes of its index may be half empty.
            DiskKind::Cairn(volume) => {
                let files = volume.unnamed.len() as u64;
                LEAVES + mib * BITMAPS_FOR_MIB + 2 * volume.index + files * UNNAMED_FILE
            }
        };
        FILESYSTEM + own
    });
    let costs = costs();
    let of_disks = record.bytes_for_disks(&costs);
    (bytes.sum::<u64>() + of_disks + record.bytes_for_files(&costs)).div_ceil(PAGE)
}

/// A record that has a reference to each frame that it names, and the address
/// spaces that those are from.
pub struct Holding {
    record: Box<Record>,
    spaces: Vec<Arc<Mm>>,
    /// The frames that several of those have, each once.
    copied: Vec<Range<u64>>,
}

impl Holding {
    /// `record` has no pages yet, and gets those in `kept`.
    pub fn new(
        mut record: Box<Record>,
        mut kept: Kept,
        spaces: Vec<Arc<Mm>>,
    ) -> Result<Self, Errno> {
        assert!(record.runs.is_empty(), "a record with frames of others");
        record.runs = kept.take();
        let mut holding = Self {
            record,
            spaces,
            copied: Vec::new(),
        };
        let runs = holding.record.runs.iter().flat_map(|runs| &runs.runs);
        holding.copied = copied_frames(runs.cloned()).map_err(|_| Errno::ENOMEM)?;
        Ok(holding)
    }

    /// Adds what the network leaves, which is at rest.
    pub fn with_network(mut self, network: Network) -> Self {
        self.record.network = Some(network);
        self
    }

    /// Adds what a namespace has as a whole, if that is anything, after those
    /// with lower numbers.
    pub fn with_net(mut self, own: NetNamespace) -> Result<Self, Errno> {
        if !own.others.is_empty() || !own.settings.is_empty() {
            push(&mut self.record.net_namespaces, own)?;
        }
        Ok(self)
    }

    /// Adds the interfaces of a namespace and the paths by them, after those of
    /// the namespaces with lower numbers.
    pub fn with_interfaces(
        mut self,
        (all, each): (Interfaces, Vec<Interface>),
        devices: Vec<TunDevice>,
        paths: Paths,
    ) -> Result<Self, Errno> {
        paths.add_to(&mut self.record)?;
        push(&mut self.record.all_interfaces, all)?;
        join(&mut self.record.interfaces, each)?;
        join(&mut self.record.tun_devices, devices)?;
        Ok(self)
    }

    /// Adds those that somebody made of others or of nothing.
    pub fn with_made(mut self, made: Made) -> Result<Self, Errno> {
        made.add_to(&mut self.record)?;
        Ok(self)
    }

    /// Adds the WireGuard interfaces of a namespace, after those of the
    /// namespaces with lower numbers. What waits there for a key does not go
    /// on.
    pub fn with_tunnels(mut self, net: u32, left: wireguard::record::Left) -> Result<Self, Errno> {
        self.count_dropped(net, &left.waiting)?;
        join(&mut self.record.wireguard_devices, left.devices)?;
        join(&mut self.record.wireguard_peers, left.peers)?;
        join(&mut self.record.wireguard_prefixes, left.prefixes)?;
        Ok(self)
    }

    /// Adds the queues that interfaces of a namespace send by, after those of
    /// the namespaces with lower numbers. What waits there does not go on.
    pub fn with_queues(mut self, net: u32, left: qdisc::record::Recorded) -> Result<Self, Errno> {
        self.count_dropped(net, &left.waiting)?;
        join(&mut self.record.transmit_queues, left.queues)?;
        Ok(self)
    }

    /// Adds what routers and the interfaces of a namespace told each other, after
    /// that of the namespaces with lower numbers.
    pub fn with_groups(mut self, left: multicast::record::Recorded) -> Result<Self, Errno> {
        join(&mut self.record.multicast_routers, left.routers)?;
        join(&mut self.record.group_reports, left.reports)?;
        Ok(self)
    }

    /// Counts for each interface of `net`, by its number, how many more packets
    /// it did not send.
    fn count_dropped(&mut self, net: u32, of_each: &[(u32, u64)]) -> Result<(), Errno> {
        let interfaces = &mut self.record.interfaces;
        let from = interfaces.partition_point(|at| at.net < net);
        for (number, packets) in of_each {
            let at = interfaces[from..].binary_search_by_key(number, |at| at.number);
            let at = from + at.map_err(|_| Errno::EAGAIN)?;
            interfaces[at].counts.sent.dropped += packets;
        }
        Ok(())
    }

    /// Adds the packet filter of a namespace and the connections that it knows
    /// of, after those of the namespaces with lower numbers.
    pub fn with_filter(mut self, left: netfilter::record::Left) -> Result<Self, Errno> {
        join(&mut self.record.packet_filter, left.filter)?;
        join(&mut self.record.legacy_tables, left.legacy)?;
        join(&mut self.record.tracked_connections, left.connections)?;
        Ok(self)
    }

    /// Adds what the log has by now.
    pub fn with_log(mut self) -> Result<Self, Errno> {
        self.record.log = Some(log::record::recorded()?);
        Ok(self)
    }

    /// Adds which control groups pay for the pages.
    pub fn with_payers(mut self) -> Result<Self, Errno> {
        let groups = &self.record.control_groups;
        if groups.iter().all(|group| group.memory.counted.is_none()) {
            return Ok(self);
        }
        let mut frames = list_of(self.frames().count())?;
        frames.extend(self.frames());
        sort_by_key(&mut frames, |frames| frames.start);
        cgroup::record::leave_payers(&mut self.record, frames.into_iter())?;
        Ok(self)
    }

    pub fn record(&self) -> &Record {
        &self.record
    }

    /// All frames that the record names, by number, and each once.
    fn all_frames(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        let of_disks = self.record.memory_frames.iter();
        let of_disks = of_disks.flat_map(|own| &own.frames);
        let of_disks = of_disks.map(|&frame| frame.into()..u64::from(frame) + 1);
        self.frames().chain(of_disks)
    }

    /// Those of all runs, which control groups pay for.
    fn frames(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        let runs = self.record.runs.iter().flat_map(|runs| &runs.runs);
        let alone = runs.filter(|run| !run.marks.contains(RunMarks::COPIED));
        let alone = alone.filter_map(frames_of);
        alone.chain(self.copied.iter().cloned())
    }
}

impl Drop for Holding {
    fn drop(&mut self) {
        drop(Kept::of(mem::take(&mut self.record.runs)));
    }
}

/// The memory of the next kernel.
pub struct Room {
    /// The frames that it is not in itself, by number.
    pub frames: Vec<Range<u64>>,
    /// How many of them it takes before it goes on with programs.
    pub own: u64,
}

impl Room {
    fn pages(&self) -> u64 {
        self.frames
            .iter()
            .map(|frames| frames.end - frames.start)
            .sum()
    }
}

/// Everything that the next kernel reads. It gives all of it back when it is
/// dropped, and then all is as if it had not been.
pub struct Programs {
    holding: Holding,
    bitmap: Bitmap,
    written: Written,
    /// The lists of the record's pages and of the bitmap's.
    lists: [Memory; 2],
}

impl Programs {
    /// Writes `holding` and what leads to it, and `page` last. Reads all of it
    /// again as the next kernel will. That one has `room` for them, which
    /// the pages that they have are a part of.
    #[inline(never)]
    pub fn leave(holding: Holding, page: &mut Memory, room: &Room) -> Result<Self, Errno> {
        let programs = Self::write(holding, page, room)?;
        steps::end("record written");
        programs.check(page)?;
        steps::end("record checked");
        Ok(programs)
    }

    /// Writes all of it. Never inlined, so that nothing of it lies on the stack
    /// while it is read again, which goes deep.
    #[inline(never)]
    fn write(holding: Holding, page: &mut Memory, room: &Room) -> Result<Self, Errno> {
        let (written, record_sum) = write_record(holding.record())?;
        let mut bitmap = Bitmap::new(frames_end())?;
        let lists = [list(&written.0)?, list(&bitmap.memory)?];
        let own = [&written.0, &lists[0], &lists[1]];
        let own = own.into_iter().flat_map(frames_in);
        let own: Vec<Range<u64>> = {
            let mut frames = list_of(own.clone().count() + bitmap.memory.pieces().len())?;
            frames.extend(own.chain(frames_in(&bitmap.memory)));
            frames
        };
        // It could not refuse any more.
        let kept = holding.all_frames().chain(own.iter().cloned());
        let kept: u64 = kept.map(|frames| frames.end - frames.start).sum();
        let needs = pages_to_read(holding.record(), record_sum.len)
            + pages_to_mount(holding.record())
            + pages_to_make(holding.record())
            // Those have to be free beside the last page that it takes. Its RAM
            // is the same, and so is their number.
            + frame::kept_from_programs() as u64;
        let left = room.pages().saturating_sub(room.own + kept);
        if left < needs {
            log!(
                Error,
                "Epitaph cannot leave its programs: the next kernel needs {} KiB for them and has {}",
                needs * PAGE / 1024,
                left * PAGE / 1024
            );
            return Err(Errno::ENOMEM);
        }
        for frames in holding.all_frames().chain(own) {
            bitmap.mark(frames)?;
        }
        // For a test that what it needs is enough.
        #[cfg(feature = "handover")]
        if cmdline::value("epitaph.handover") == Some("tight") {
            bitmap.mark_last(&room.frames, left - needs)?;
        }
        let place = |list: &Memory, sum| Place {
            sum,
            list: list.pieces()[0].phys,
        };
        let handover = Handover {
            machine: Machine::THIS.number(),
            record: place(&lists[0], record_sum),
            bitmap: place(&lists[1], sum_of(&bitmap.memory)),
        };
        handover.write(page.page(0));
        Ok(Self {
            holding,
            bitmap,
            written,
            lists,
        })
    }

    /// Reads it all as the next kernel will, and looks at the programs once
    /// more: whatever they have in place has to be among it.
    #[inline(never)]
    fn check(&self, page: &Memory) -> Result<(), Errno> {
        let own = self.holding.record();
        let is_same = left::Left::at(mm::boot_info(), page.pieces()[0].phys)
            .and_then(|left| left.has(own))
            .map_err(errno_of)?;
        if !is_same {
            return Err(refused(&"the record reads as another one"));
        }
        let is_marked = |frame| self.bitmap.has(frame);
        if !self.marked().flatten().all(is_marked) {
            return Err(refused(&"a page of the record is not kept"));
        }
        // No frame is there twice, or its mark would have failed.
        let take = &mut |frame| is_marked(frame);
        let checked = match own.processes.is_empty() {
            // Tests leave the memory of a program without its process, which
            // the next kernel would refuse.
            #[cfg(feature = "ktest")]
            true if !own.spaces.is_empty() => Ok(()),
            true => own.check_without_programs(take),
            false => own.check(Surroundings {
                user_end: USER_END,
                take,
            }),
        };
        checked.map_err(errno_of)?;
        arrive::check(own).map_err(errno_of)?;
        let spaces = &self.holding.spaces;
        spaces
            .iter()
            .try_for_each(|mm| user::leave::check(mm, is_marked))
    }

    /// The keys that the record was written from, those of tunnels and of disks
    /// too. All are wiped when they go.
    pub fn take_keys(&mut self) -> impl Send {
        let record = &mut self.holding.record;
        (
            mem::take(&mut record.keys),
            mem::take(&mut record.wireguard_devices),
            mem::take(&mut record.wireguard_peers),
            mem::take(&mut record.mapped_targets),
        )
    }

    /// Changes one bit of the bitmap, which the next kernel has to notice.
    #[cfg(feature = "handover")]
    pub fn damage(&mut self) {
        let word = PhysAddr::new(self.bitmap.pages[0])
            .to_virt()
            .as_ptr::<u64>();
        // SAFETY: the page is the bitmap's, and `self` has that alone.
        unsafe { *word ^= 1 << 40 };
    }

    /// The frames that have to have a bit in the bitmap, and no others.
    pub fn marked(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        let own = [&self.written.0, &self.bitmap.memory];
        let own = own.into_iter().chain(&self.lists);
        let own = own.flat_map(frames_in);
        self.holding.all_frames().chain(own)
    }
}

/// Says why, and gives what the program gets.
pub(crate) fn refused(why: &dyn core::fmt::Display) -> Errno {
    log!(Error, "Epitaph cannot leave its programs: {why}");
    Errno::EIO
}

fn errno_of(why: handover::Error) -> Errno {
    match why.why {
        Why::NoMemory => Errno::ENOMEM,
        _ => refused(&why),
    }
}

/// The end of the frames that the next kernel may hand out, by number.
fn frames_end() -> usize {
    let ram = map::in_reach(mm::firmware_map(mm::boot_info()));
    let free = ram.filter(|range| range.is_usable() || memory_type_is_loaded(range.memory_type));
    free.map(|range| (range.end() / PAGE) as usize)
        .max()
        .unwrap_or(0)
}

fn frames_in(memory: &Memory) -> impl Iterator<Item = Range<u64>> + Clone + '_ {
    let pieces = memory.pieces().iter();
    pieces.map(|piece| piece.phys / PAGE..(piece.phys + piece.len) / PAGE)
}

struct Filling<'a> {
    memory: &'a mut Memory,
    at: u64,
}

impl Sink for Filling<'_> {
    fn add(&mut self, bytes: &[u8]) -> Result<(), Why> {
        self.memory.write(self.at, bytes);
        self.at += bytes.len() as u64;
        Ok(())
    }
}

/// The pages of a record. It has secrets, such as the payloads of keys, what the
/// sequence numbers of connections are made from, and what programs wrote to each
/// other, so they are wiped before they are free.
struct Written(Memory);

impl Drop for Written {
    fn drop(&mut self) {
        let _ = self.0.fill(0..self.0.len(), |bytes| {
            ::random::wipe(bytes);
            Ok(())
        });
    }
}

fn write_record(record: &Record) -> Result<(Written, Sum), Errno> {
    let mut written = Written(anywhere(record.length().map_err(errno_of)?)?);
    let filling = Filling {
        memory: &mut written.0,
        at: 0,
    };
    let (_, sum) = record.write(filling).map_err(errno_of)?;
    Ok((written, sum))
}

fn anywhere(len: u64) -> Result<Memory, Errno> {
    Memory::new(ANY, len, &mut Supply::new(0..0)).ok_or(Errno::ENOMEM)
}

struct Bitmap {
    memory: Memory,
    /// Where each page of it is, as frames come in no order.
    pages: Vec<u64>,
}

impl Bitmap {
    /// One without a mark but on what lies past the end.
    fn new(end: usize) -> Result<Self, Errno> {
        let len = bitmap::bytes_for(end).next_multiple_of(PAGE_SIZE) as u64;
        let mut memory = anywhere(len)?;
        memory.fill(0..len, |bytes| {
            bytes.fill(0);
            Ok(())
        })?;
        let mut pages = list_of((len / PAGE) as usize)?;
        pages.extend(frames_in(&memory).flatten().map(|frame| frame * PAGE));
        let mut bitmap = Self { memory, pages };
        bitmap.mark(end as u64..len * u64::from(u8::BITS))?;
        Ok(bitmap)
    }

    fn has(&self, frame: u64) -> bool {
        let mut words = bitmap::bits_of(frame..frame + 1);
        words.all(|(index, bits)| {
            let page = self.pages.get(index * WORD / PAGE_SIZE);
            page.is_some_and(|page| {
                let words = self.memory.bytes(*page).as_chunks::<WORD>().0;
                u64::from_le_bytes(words[index % (PAGE_SIZE / WORD)]) & bits != 0
            })
        })
    }

    /// Marks as many as `count` of the `frames` that have none, from the last
    /// one on.
    #[cfg(feature = "handover")]
    fn mark_last(&mut self, frames: &[Range<u64>], count: u64) -> Result<(), Errno> {
        let mut left = count;
        for frame in frames.iter().rev().flat_map(|frames| frames.clone().rev()) {
            if left == 0 {
                break;
            }
            if !self.has(frame) {
                self.mark(frame..frame + 1)?;
                left -= 1;
            }
        }
        Ok(())
    }

    /// Fails if one of the frames has a mark already: it would have two
    /// owners.
    fn mark(&mut self, frames: Range<u64>) -> Result<(), Errno> {
        for (index, bits) in bitmap::bits_of(frames) {
            let Some(page) = self.pages.get(index * WORD / PAGE_SIZE) else {
                return Err(refused(&"a page that is not in RAM"));
            };
            let words = PhysAddr::new(*page).to_virt().as_ptr::<u64>();
            // SAFETY: the page is `memory`'s, and `self` has that alone.
            let word = unsafe { &mut *words.add(index % (PAGE_SIZE / WORD)) };
            if *word & bits != 0 {
                return Err(refused(&"a page that two have"));
            }
            *word |= bits;
        }
        Ok(())
    }
}

fn sum_of(memory: &Memory) -> Sum {
    let mut sum = Sum::default();
    for frame in frames_in(memory).flatten() {
        sum.add(memory.bytes(frame * PAGE));
        reschedule_if_needed();
    }
    sum
}

/// The pages that list the pieces of `memory`, the first one first.
fn list(memory: &Memory) -> Result<Memory, Errno> {
    let mut pieces = list_of(memory.pieces().len())?;
    pieces.extend(memory.pieces().iter().map(|piece| Piece {
        start: piece.phys,
        len: piece.len,
    }));
    let count = pieces.len().div_ceil(LISTED);
    let mut lists = anywhere(count as u64 * PAGE)?;
    let mut places = list_of(count + 1)?;
    places.extend(frames_in(&lists).flatten().map(|frame| frame * PAGE));
    places.push(0);
    for (index, pieces) in pieces.chunks(LISTED).enumerate() {
        page::write_list(pieces, places[index + 1], lists.page(index as u64));
    }
    Ok(lists)
}
