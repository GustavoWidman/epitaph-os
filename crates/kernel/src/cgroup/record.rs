//! The groups on their way to the next kernel: what somebody set, what was
//! counted so far and what programs changed of their files. Who is in one says
//! the process, and the next kernel counts those as they come.

use alloc::string::String;

use abi::Errno;
use cgroup::{
    cpu::{self, Limit},
    cpuset::{Asked, Partition},
    kept::{Kept, Pids},
    memory::{self as limits, Counted, Reclaimed, NO_LIMIT},
    Controllers,
};
use handover::{
    parts::{
        Group, GroupControllers, GroupCpus, GroupFile, GroupMemory, GroupPages, GroupPartition,
        GroupProcesses, GroupTime, Groups,
    },
    section::Section,
    Bytes, Error, Record, Why,
};

use super::{account, files::Dir, memory, with_tree, Id, ROOT};
use crate::{
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    log,
    sched::{self, Sample, Split},
};

const CONTROLLERS: [(Controllers, GroupControllers); Controllers::COUNT] = [
    (Controllers::CPU, GroupControllers::CPU),
    (Controllers::MEMORY, GroupControllers::MEMORY),
    (Controllers::PIDS, GroupControllers::PIDS),
    (Controllers::CPUSET, GroupControllers::CPUSET),
];

/// Adds all groups to `record`.
pub fn leave(record: &mut Record) -> Result<(), Errno> {
    let mut next = Some(ROOT);
    while let Some(id) = next {
        let (kept, dir) = with_tree(|tree| (tree.kept(id), tree.handle(id)));
        if !with_tree(|tree| tree.is_at_rest(id)) {
            return Err(refused(&"a control group that something else names"));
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
    Ok(())
}

/// Asks for memory without the lock of the hierarchy, as others wait for that.
fn name_of(id: Id) -> Result<Bytes, Errno> {
    let mut name = list_of(with_tree(|tree| tree.name(id).len()))?;
    // A group has its name for good.
    with_tree(|tree| name.extend_from_slice(tree.name(id)));
    Ok(Bytes(name))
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
        // Nobody has looked at the frames yet.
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
