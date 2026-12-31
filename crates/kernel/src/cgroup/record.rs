//! The groups on their way to the next kernel: what somebody set, what was
//! counted so far and what programs changed of their files. Who is in one says
//! the process, and the next kernel counts those as they come.

use alloc::{collections::BTreeMap, string::String, sync::Arc, vec::Vec};
use core::{mem, ops::Range};

use abi::Errno;
use cgroup::{
    cpu::{self, Limit},
    cpuset::{Asked, Partition},
    io::{Counts, Weights},
    kept::{Kept, Pids},
    memory::{self as limits, Counted, Reclaimed, NO_LIMIT},
    Controllers,
};
use handover::{
    parts::{
        Group, GroupControllers, GroupCpus, GroupDisk, GroupDisks, GroupFile, GroupMemory,
        GroupPages, GroupPartition, GroupProcesses, GroupTime, Groups, Payer, Payers,
    },
    section::Section,
    sort_by_key, Bytes, Error, Record, Why,
};
use vfs::Dev;

use super::{account, files::Dir, io, memory, with_tree, Id, Tree, ROOT};
use crate::{
    block::{self, BlockDevice},
    kexec::{
        memory::{gather, list_of, make_room, push},
        programs::refused,
    },
    log,
    mm::PhysAddr,
    sched::{self, reschedule_if_needed, Sample, Split},
};

const CONTROLLERS: [(Controllers, GroupControllers); Controllers::COUNT] = [
    (Controllers::CPU, GroupControllers::CPU),
    (Controllers::MEMORY, GroupControllers::MEMORY),
    (Controllers::PIDS, GroupControllers::PIDS),
    (Controllers::CPUSET, GroupControllers::CPUSET),
    (Controllers::IO, GroupControllers::IO),
];

/// Adds all groups to `record`.
pub fn leave(record: &mut Record) -> Result<(), Errno> {
    let mut next = Some(ROOT);
    while let Some(id) = next {
        let (kept, dir) = with_tree(|tree| (tree.kept(id), tree.handle(id)));
        if !with_tree(|tree| tree.is_at_rest(id)) {
            return Err(refused(&"a control group that a fork is about to use"));
        }
        if !with_tree(|tree| tree.is_settled(id)) {
            return Err(refused(&"a control group that has not frozen yet"));
        }
        if !kept.is_removed {
            dir.leave_files(&mut record.group_files)?;
        }
        let group = recorded(kept, name_of(id)?, &dir)?;
        push(&mut record.control_groups, group)?;
        next = with_tree(|tree| tree.after(id));
    }
    record.groups = Some(Groups {
        last: with_tree(|tree| tree.last()),
    });
    leave_disks(record)
}

/// Adds what the groups of `record` sent to disks, all that the CPUs counted
/// together, and the weights that somebody gave them.
fn leave_disks(record: &mut Record) -> Result<(), Errno> {
    let mut disks = Vec::new();
    gather(&mut disks, |take| block::for_each_disk(take))?;
    let is_counted = |group: &&Group| {
        let has_io = |tree: &mut Tree| tree.controllers(group.number).contains(Controllers::IO);
        group.number != ROOT && !group.is_removed && with_tree(has_io)
    };
    for group in record.control_groups.iter().filter(is_counted) {
        let left = disks_of(group.number, &disks)?;
        if !left.disks.is_empty() || left.weight != Weights::NEW.default {
            push(&mut record.group_disks, left)?;
        }
    }
    Ok(())
}

fn disks_of(group: Id, disks: &[Arc<BlockDevice>]) -> Result<GroupDisks, Errno> {
    let mut weights = Vec::new();
    gather(&mut weights, |take| {
        with_tree(|tree| tree.io_weights(group).disks.iter().for_each(take))
    })?;
    let mut left = GroupDisks {
        group,
        weight: with_tree(|tree| tree.io_weights(group).default),
        disks: Vec::new(),
    };
    for disk in disks {
        let sent = disk.disk.stats.sent_by(&[group]);
        let own = weights.iter().find(|(own, _)| *own == io::number(disk));
        if own.is_none() && sent.is_empty() {
            continue;
        }
        let Counts { bytes, requests } = sent;
        let own = GroupDisk {
            device: disk.dev.encode(),
            weight: own.map(|&(_, weight)| weight),
            bytes,
            requests,
        };
        push(&mut left.disks, own)?;
    }
    sort_by_key(&mut left.disks, |disk| disk.device);
    Ok(left)
}

/// Asks for memory without the lock of the hierarchy, as others wait for that.
fn name_of(id: Id) -> Result<Bytes, Errno> {
    let mut name = list_of(with_tree(|tree| tree.name(id).len()))?;
    // A group has its name for good.
    with_tree(|tree| name.extend_from_slice(tree.name(id)));
    Ok(Bytes(name))
}

/// Adds to `record` who pays for each of the `frames`, which rise and are those
/// of its programs and files.
pub fn leave_payers(
    record: &mut Record,
    frames: impl Iterator<Item = Range<u64>>,
) -> Result<(), Errno> {
    // Nobody pays for those before the first one.
    let (mut number, mut group) = (0, 0);
    let mut pages = 0;
    let groups = &mut record.control_groups;
    for frames in frames {
        for frame in frames {
            let own = memory::number_of(PhysAddr::from_pfn(frame as usize));
            if own != number {
                number = own;
                let next = match number {
                    0 => 0,
                    number => memory::group_of(number),
                };
                if next != group {
                    count(groups, group, mem::take(&mut pages))?;
                    group = next;
                    add_payer(&mut record.payers, Payer { frame, group })?;
                }
            }
            pages += 1;
        }
        reschedule_if_needed();
    }
    count(groups, group, pages)
}

/// Adds `pages` to those that `number` pays for, unless that is nobody. The
/// `groups` are in the order of their numbers.
fn count(groups: &mut [Group], number: Id, pages: u64) -> Result<(), Errno> {
    if number == 0 {
        return Ok(());
    }
    let at = groups.binary_search_by_key(&number, |group| group.number);
    let of_memory = at.ok().and_then(|at| groups[at].memory.counted.as_mut());
    let of_memory = of_memory.ok_or_else(|| refused(&"a page of a group that is not counted"))?;
    of_memory.pages += pages;
    Ok(())
}

fn add_payer(all: &mut Vec<Payers>, payer: Payer) -> Result<(), Errno> {
    let has_room = |last: &Payers| last.payers.len() < Payers::MOST;
    if !all.last().is_some_and(has_room) {
        push(all, Payers { payers: Vec::new() })?;
    }
    let last = all.last_mut().expect("one was there or came");
    make_room(&mut last.payers, 1)?;
    last.payers.push(payer);
    Ok(())
}

/// Who pays for the pages that come along.
#[derive(Default)]
pub struct Paying {
    left: Vec<Payers>,
    accounts: BTreeMap<Id, Paid>,
    /// The frames that were looked for last, and who pays for them.
    frames: Range<u64>,
    group: Id,
}

struct Paid {
    account: Arc<memory::Account>,
    /// So many are charged and did not come yet.
    ahead: u64,
}

impl Paying {
    /// Those of `record`, whose groups are there. The groups pay for all of the
    /// pages at once, so that what the kernel takes for their programs
    /// meanwhile finds as much room below a limit as there will be.
    pub fn of(record: &mut Record) -> Self {
        let mut accounts = BTreeMap::new();
        for left in &record.control_groups {
            let pages = left.memory.counted.as_ref().map_or(0, |own| own.pages);
            let account = with_tree(|tree| tree.find(left.number)).and_then(|dir| dir.memory());
            if let (Some(account), 1..) = (account, pages) {
                memory::expect(&account, pages);
                let ahead = pages;
                accounts.insert(left.number, Paid { account, ahead });
            }
        }
        Self {
            left: mem::take(&mut record.payers),
            accounts,
            frames: 0..0,
            group: 0,
        }
    }

    /// Notes that the page at `frame` has come and holds something of `kind`.
    pub fn charge(&mut self, frame: PhysAddr, kind: memory::Kind) {
        let number = frame.pfn() as u64;
        if !self.frames.contains(&number) {
            (self.frames, self.group) = self.look_for(number);
        }
        let paid = self.accounts.get_mut(&self.group);
        let account = paid.map(|paid| {
            match paid.ahead.checked_sub(1) {
                Some(ahead) => paid.ahead = ahead,
                None => memory::expect(&paid.account, 1),
            }
            &*paid.account
        });
        memory::charge_ahead(account, frame, kind);
    }

    /// Who pays for `frame`, and the frames around it that the same one pays
    /// for.
    fn look_for(&self, frame: u64) -> (Range<u64>, Id) {
        let after = |payers: &[Payer]| payers.partition_point(|payer| payer.frame <= frame);
        let first = |part: &Payers| part.payers.first().map_or(u64::MAX, |payer| payer.frame);
        let part = self.left.partition_point(|part| first(part) <= frame);
        let next = self.left.get(part).map_or(u64::MAX, first);
        let Some(part) = part.checked_sub(1).map(|at| &self.left[at].payers) else {
            return (0..next, 0);
        };
        let at = after(part);
        let end = part.get(at).map_or(next, |payer| payer.frame);
        let Payer { frame, group } = part[at - 1];
        (frame..end, group)
    }
}

impl Drop for Paying {
    fn drop(&mut self) {
        for Paid { account, ahead } in self.accounts.values() {
            memory::expect_no_more(account, *ahead);
        }
    }
}

/// Has the groups pay for what the kernel takes to make their programs. The
/// calling thread is the one that makes them.
#[derive(Default)]
pub struct Making {
    /// 0 for nobody.
    group: Id,
    /// The bytes that would have left too little room below the limits of each.
    unpaid: BTreeMap<Id, u64>,
}

impl Making {
    /// From now on `group` pays, or nobody for 0.
    pub fn is_for(&mut self, group: Id) {
        let last = mem::replace(&mut self.group, group);
        if last == group {
            return;
        }
        let account = match group {
            0 => None,
            group => with_tree(|tree| account(tree, group)),
        };
        let unpaid = memory::pay_for(account);
        if unpaid != 0 && last != 0 {
            *self.unpaid.entry(last).or_insert(0) += unpaid;
        }
    }
}

impl Drop for Making {
    fn drop(&mut self) {
        self.is_for(0);
        for (&group, bytes) in &self.unpaid {
            let path = with_tree(|tree| tree.path(group, ROOT)).unwrap_or_default();
            log!(
                Info,
                "Epitaph has nobody pay for {} KiB that it took for programs in {}, which is \
                 close to its limit",
                bytes.div_ceil(1024),
                String::from_utf8_lossy(&path).escape_debug()
            );
        }
    }
}

fn recorded(kept: Kept, name: Bytes, dir: &Dir) -> Result<Group, Errno> {
    let Kept {
        id,
        parent,
        is_removed,
        subtree_control,
        max_depth,
        max_descendants,
        freeze,
        cpu,
        cpuset,
        memory,
        memory_events,
        own_memory_events,
        pids,
    } = kept;
    let most = |count: i32| {
        let count = u32::try_from(count).ok();
        count.filter(|&count| count != i32::MAX as u32)
    };
    let given = CONTROLLERS.into_iter();
    let given = given.filter(|(own, _)| subtree_control.contains(*own));
    let (owner, directory) = dir.recorded()?;
    Ok(Group {
        number: id,
        above: parent.unwrap_or(0),
        name,
        is_removed,
        directory,
        owner,
        controllers: given.fold(GroupControllers::default(), |all, (_, one)| all.with(one)),
        most_levels: most(max_depth),
        most_groups: most(max_descendants),
        is_to_freeze: freeze,
        time: time(cpu, &dir.cpu().kept()),
        cpus: cpus(cpuset),
        memory: GroupMemory {
            events: memory_events,
            own_events: own_memory_events,
            counted: dir.memory().map(|account| pages(account.counted())),
            ..limits_of(memory)
        },
        processes: processes(pids),
        pressure: dir.pressure.as_ref().map(|monitor| monitor.recorded()),
    })
}

fn time(settings: cpu::Settings, kept: &sched::Kept) -> GroupTime {
    let cpu::Settings {
        shares,
        limit: Limit { quota, period },
    } = settings;
    let sched::Kept {
        pool:
            cpu::Kept {
                left,
                end,
                used: was_used,
                periods,
                throttled_periods,
                throttled_time,
            },
        used: Sample {
            ran,
            user_ticks,
            system_ticks,
        },
        shown: Split { user, system },
    } = *kept;
    GroupTime {
        shares,
        quota,
        period,
        left,
        period_end: end,
        was_used,
        periods,
        throttled_periods,
        throttled: throttled_time,
        used: [ran, user_ticks, system_ticks],
        shown: [user, system],
    }
}

fn time_again(left: &GroupTime) -> (cpu::Settings, sched::Kept) {
    // Without `..`, as whoever adds a field has to see to it here.
    let GroupTime {
        shares,
        quota,
        period,
        left,
        period_end,
        was_used,
        periods,
        throttled_periods,
        throttled,
        used: [ran, user_ticks, system_ticks],
        shown: [user, system],
    } = *left;
    let settings = cpu::Settings {
        shares,
        limit: Limit { quota, period },
    };
    let kept = sched::Kept {
        pool: cpu::Kept {
            left,
            end: period_end,
            used: was_used,
            periods,
            throttled_periods,
            throttled_time: throttled,
        },
        used: Sample {
            ran,
            user_ticks,
            system_ticks,
        },
        shown: Split { user, system },
    };
    (settings, kept)
}

fn cpus(asked: Asked) -> GroupCpus {
    let Asked {
        cpus,
        mems,
        exclusive,
        partition,
    } = asked;
    GroupCpus {
        cpus,
        nodes: mems,
        exclusive,
        partition: match partition {
            Partition::Member => GroupPartition::Member,
            Partition::Root => GroupPartition::Root,
            Partition::Isolated => GroupPartition::Isolated,
        },
    }
}

fn cpus_again(left: &GroupCpus) -> Asked {
    // Without `..`, as whoever adds a field has to see to it here.
    let GroupCpus {
        cpus,
        nodes,
        exclusive,
        partition,
    } = left;
    Asked {
        cpus: *cpus,
        mems: *nodes,
        exclusive: *exclusive,
        partition: match partition {
            GroupPartition::Member => Partition::Member,
            GroupPartition::Root => Partition::Root,
            GroupPartition::Isolated => Partition::Isolated,
        },
    }
}

/// The limits alone.
fn limits_of(settings: limits::Settings) -> GroupMemory {
    let limits::Settings {
        max,
        high,
        min,
        low,
        swap_max,
        whole,
    } = settings;
    let limit = |pages: u64| (pages != NO_LIMIT).then_some(pages);
    GroupMemory {
        most: limit(max),
        high: limit(high),
        least: limit(min),
        low: limit(low),
        most_swap: limit(swap_max),
        ends_whole: whole,
        events: [0; limits::EVENTS],
        own_events: [0; limits::EVENTS],
        counted: None,
    }
}

fn pages(counted: Counted) -> GroupPages {
    let Counted {
        peak,
        recent_peak,
        swap_peak,
        swap_events,
        reclaimed: Reclaimed {
            scanned,
            taken,
            aged,
        },
        faults,
        major_faults,
    } = counted;
    GroupPages {
        // Of [`leave_payers`].
        pages: 0,
        peak,
        recent_peak,
        swap_peak,
        swap_events,
        scanned,
        taken,
        aged,
        faults,
        major_faults,
    }
}

fn pages_again(left: &GroupPages) -> Counted {
    // Without `..`, as whoever adds a field has to see to it here.
    let GroupPages {
        // [`Paying`] has these.
        pages: _,
        peak,
        recent_peak,
        swap_peak,
        swap_events,
        scanned,
        taken,
        aged,
        faults,
        major_faults,
    } = *left;
    Counted {
        peak,
        recent_peak,
        swap_peak,
        swap_events,
        reclaimed: Reclaimed {
            scanned,
            taken,
            aged,
        },
        faults,
        major_faults,
    }
}

fn processes(pids: Pids) -> GroupProcesses {
    let Pids {
        max,
        peak,
        events,
        own_events,
    } = pids;
    GroupProcesses {
        most: max,
        peak,
        refused: events,
        own_refused: own_events,
    }
}

/// Makes the groups of `record`, before anybody is in one.
pub fn arrive(record: &Record) -> Result<(), Error> {
    let of = |part: &'static str| move |why| Error { part, why };
    for left in &record.control_groups {
        go_on(left).map_err(of(Group::NAME))?;
    }
    if let Some(Groups { last }) = record.groups {
        with_tree(|tree| tree.go_on_after(last));
    }
    for GroupFile { group, name, inode } in &record.group_files {
        let dir = with_tree(|tree| tree.find(*group));
        let is_there = dir.map_or(Ok(false), |dir| dir.go_on_with_file(&name.0, inode));
        if !is_there.map_err(of(GroupFile::NAME))? {
            log!(
                Warning,
                "Epitaph has no file {} in a control group, whose owner is lost",
                String::from_utf8_lossy(&name.0).escape_debug()
            );
        }
    }
    Ok(())
}

/// Has the groups of `record` go on with what they sent to disks and with their
/// weights for these, once all disks are there that something of the last kernel
/// is on. What they had of a disk that is not there ends here.
pub fn go_on_with_disks(record: &Record) {
    for GroupDisks {
        group,
        weight,
        disks,
    } in &record.group_disks
    {
        let mut weights = Weights {
            default: *weight,
            disks: Vec::new(),
        };
        for left in disks {
            // Without `..`, as whoever adds a field has to see to it here.
            let GroupDisk {
                device,
                weight,
                bytes,
                requests,
            } = *left;
            let device = block::device(Dev::decode(device));
            let Some(device) = device.filter(|device| device.is_whole()) else {
                continue;
            };
            device.disk.stats.count(*group, Counts { bytes, requests });
            let own = weight.map(|weight| (io::number(&device), weight));
            weights.disks.extend(own);
        }
        with_tree(|tree| tree.go_on_with_weights(*group, weights));
    }
}

fn go_on(left: &Group) -> Result<(), Why> {
    // Without `..`, as whoever adds a field has to see to it here.
    let Group {
        number,
        above,
        name,
        is_removed,
        directory,
        owner: [user, group],
        controllers,
        most_levels,
        most_groups,
        is_to_freeze,
        time,
        cpus,
        memory: of_memory,
        processes,
        pressure,
    } = left;
    let id: Id = *number;
    let above = with_tree(|tree| (id != ROOT).then(|| tree.handle(*above)));
    let dir = match &above {
        Some(above) => Dir::new(id, 0, *user, *group, Some(above)),
        None => with_tree(|tree| tree.handle(ROOT)),
    };
    dir.go_on_as(directory)?;
    let (time, used) = time_again(time);
    let given = CONTROLLERS.into_iter();
    let given = given.filter(|(_, own)| controllers.contains(*own));
    let most = |count: Option<u32>| {
        let count = count.and_then(|count| i32::try_from(count).ok());
        count.unwrap_or(i32::MAX)
    };
    let (memory, events, own_events, counted) = memory_again(of_memory);
    let kept = Kept {
        id,
        parent: above.as_ref().map(|above| above.id()),
        is_removed: *is_removed,
        subtree_control: given.fold(Controllers::NONE, |all, (one, _)| all.with(one)),
        max_depth: most(*most_levels),
        max_descendants: most(*most_groups),
        freeze: *is_to_freeze,
        cpu: time,
        cpuset: cpus_again(cpus),
        memory,
        memory_events: events,
        own_memory_events: own_events,
        pids: pids_again(processes),
    };
    let name = name.0.clone();
    let made = with_tree(|tree| tree.go_on(kept, name, dir.clone()));
    made.map_err(|_| Why::Value("a group that has no place"))?;
    dir.cpu().go_on(time, &used);
    if let (Some(monitor), Some(left)) = (&dir.pressure, pressure) {
        monitor.go_on_as(left);
    }
    let Some(above) = above else {
        return Ok(());
    };
    if *is_removed {
        if let Some(monitor) = &dir.pressure {
            monitor.remove(id);
        }
        return Ok(());
    }
    above.has_another();
    let is_counted = with_tree(|tree| {
        let is_counted = tree.has(id, cgroup::File::MemoryCurrent);
        is_counted.then(|| account(tree, above.id()))
    });
    if let Some(account_above) = is_counted {
        dir.count_memory(true, account_above);
        with_tree(|tree| io::charge(tree, id));
        if let Some(account) = dir.memory() {
            memory::configure(&account, memory);
            counted
                .into_iter()
                .for_each(|counted| account.go_on(counted));
        }
    }
    Ok(())
}

type Events = [u64; limits::EVENTS];

fn memory_again(left: &GroupMemory) -> (limits::Settings, Events, Events, Option<Counted>) {
    // Without `..`, as whoever adds a field has to see to it here.
    let GroupMemory {
        most,
        high,
        least,
        low,
        most_swap,
        ends_whole,
        events,
        own_events,
        counted,
    } = left;
    let limit = |pages: &Option<u64>| pages.map_or(NO_LIMIT, |pages| pages.min(NO_LIMIT));
    let settings = limits::Settings {
        max: limit(most),
        high: limit(high),
        min: limit(least),
        low: limit(low),
        swap_max: limit(most_swap),
        whole: *ends_whole,
    };
    (
        settings,
        *events,
        *own_events,
        counted.as_ref().map(pages_again),
    )
}

fn pids_again(left: &GroupProcesses) -> Pids {
    // Without `..`, as whoever adds a field has to see to it here.
    let GroupProcesses {
        most,
        peak,
        refused,
        own_refused,
    } = *left;
    Pids {
        max: most,
        peak,
        events: refused,
        own_events: own_refused,
    }
}
