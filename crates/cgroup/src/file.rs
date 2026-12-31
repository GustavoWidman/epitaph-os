//! The files of a group: which ones it has, what each says, and what a
//! write to it does.

use alloc::{format, string::String};
use core::fmt::Write;

use abi::Errno;

use super::{
    control::Controllers,
    io, memory,
    number::{int, integer, trimmed},
    Id, Result, Tree, PIDS_MAX, ROOT,
};

/// A file every group has, or every group with some controller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum File {
    Controllers,
    Events,
    Freeze,
    Kill,
    MaxDepth,
    MaxDescendants,
    Pressure,
    Procs,
    Stat,
    SubtreeControl,
    Threads,
    Type,
    CpuMax,
    CpuPressure,
    CpuStat,
    CpuWeight,
    CpuWeightNice,
    CpusetCpus,
    CpusetCpusEffective,
    CpusetCpusExclusive,
    CpusetCpusExclusiveEffective,
    CpusetCpusPartition,
    CpusetMems,
    CpusetMemsEffective,
    IoPressure,
    MemoryCurrent,
    MemoryEvents,
    MemoryEventsLocal,
    MemoryHigh,
    MemoryLow,
    MemoryMax,
    MemoryMin,
    MemoryOomGroup,
    MemoryPeak,
    MemoryPressure,
    MemoryReclaim,
    MemoryStat,
    MemorySwapCurrent,
    MemorySwapEvents,
    MemorySwapMax,
    MemorySwapPeak,
    PidsCurrent,
    PidsEvents,
    PidsEventsLocal,
    PidsMax,
    PidsPeak,
    IoStat,
    IoWeight,
}

impl File {
    /// Each with its name and its permission bits. Programs know a file by a
    /// number that follows from its place here, also under the next kernel, so
    /// a new one comes last.
    const NAMED: [(File, &'static str, u32); 48] = [
        (File::Controllers, "cgroup.controllers", 0o444),
        (File::Events, "cgroup.events", 0o444),
        (File::Freeze, "cgroup.freeze", 0o644),
        (File::Kill, "cgroup.kill", 0o200),
        (File::MaxDepth, "cgroup.max.depth", 0o644),
        (File::MaxDescendants, "cgroup.max.descendants", 0o644),
        (File::Pressure, "cgroup.pressure", 0o644),
        (File::Procs, "cgroup.procs", 0o644),
        (File::Stat, "cgroup.stat", 0o444),
        (File::SubtreeControl, "cgroup.subtree_control", 0o644),
        (File::Threads, "cgroup.threads", 0o644),
        (File::Type, "cgroup.type", 0o644),
        (File::CpuMax, "cpu.max", 0o644),
        (File::CpuPressure, "cpu.pressure", 0o644),
        (File::CpuStat, "cpu.stat", 0o444),
        (File::CpuWeight, "cpu.weight", 0o644),
        (File::CpuWeightNice, "cpu.weight.nice", 0o644),
        (File::CpusetCpus, "cpuset.cpus", 0o644),
        (File::CpusetCpusEffective, "cpuset.cpus.effective", 0o444),
        (File::CpusetCpusExclusive, "cpuset.cpus.exclusive", 0o644),
        (
            File::CpusetCpusExclusiveEffective,
            "cpuset.cpus.exclusive.effective",
            0o444,
        ),
        (File::CpusetCpusPartition, "cpuset.cpus.partition", 0o644),
        (File::CpusetMems, "cpuset.mems", 0o644),
        (File::CpusetMemsEffective, "cpuset.mems.effective", 0o444),
        (File::IoPressure, "io.pressure", 0o644),
        (File::MemoryCurrent, "memory.current", 0o444),
        (File::MemoryEvents, "memory.events", 0o444),
        (File::MemoryEventsLocal, "memory.events.local", 0o444),
        (File::MemoryHigh, "memory.high", 0o644),
        (File::MemoryLow, "memory.low", 0o644),
        (File::MemoryMax, "memory.max", 0o644),
        (File::MemoryMin, "memory.min", 0o644),
        (File::MemoryOomGroup, "memory.oom.group", 0o644),
        (File::MemoryPeak, "memory.peak", 0o644),
        (File::MemoryPressure, "memory.pressure", 0o644),
        (File::MemoryReclaim, "memory.reclaim", 0o200),
        (File::MemoryStat, "memory.stat", 0o444),
        (File::MemorySwapCurrent, "memory.swap.current", 0o444),
        (File::MemorySwapEvents, "memory.swap.events", 0o444),
        (File::MemorySwapMax, "memory.swap.max", 0o644),
        (File::MemorySwapPeak, "memory.swap.peak", 0o644),
        (File::PidsCurrent, "pids.current", 0o444),
        (File::PidsEvents, "pids.events", 0o444),
        (File::PidsEventsLocal, "pids.events.local", 0o444),
        (File::PidsMax, "pids.max", 0o644),
        (File::PidsPeak, "pids.peak", 0o444),
        (File::IoStat, "io.stat", 0o444),
        (File::IoWeight, "io.weight", 0o644),
    ];

    pub fn all() -> impl Iterator<Item = File> {
        Self::NAMED.into_iter().map(|(file, ..)| file)
    }

    pub fn named(name: &[u8]) -> Option<File> {
        Self::NAMED
            .into_iter()
            .find(|(_, known, _)| known.as_bytes() == name)
            .map(|(file, ..)| file)
    }

    pub fn name(self) -> &'static str {
        Self::NAMED[self as usize].1
    }

    pub fn mode(self) -> u32 {
        Self::NAMED[self as usize].2
    }

    /// The controller the file belongs to, if not to every group.
    pub fn controller(self) -> Controllers {
        match self {
            File::CpuMax | File::CpuWeight | File::CpuWeightNice => Controllers::CPU,
            File::CpusetCpus
            | File::CpusetCpusEffective
            | File::CpusetCpusExclusive
            | File::CpusetCpusExclusiveEffective
            | File::CpusetCpusPartition
            | File::CpusetMems
            | File::CpusetMemsEffective => Controllers::CPUSET,
            File::MemoryCurrent
            | File::MemoryEvents
            | File::MemoryEventsLocal
            | File::MemoryHigh
            | File::MemoryLow
            | File::MemoryMax
            | File::MemoryMin
            | File::MemoryOomGroup
            | File::MemoryPeak
            | File::MemoryReclaim
            | File::MemoryStat
            | File::MemorySwapCurrent
            | File::MemorySwapEvents
            | File::MemorySwapMax
            | File::MemorySwapPeak => Controllers::MEMORY,
            File::PidsCurrent
            | File::PidsEvents
            | File::PidsEventsLocal
            | File::PidsMax
            | File::PidsPeak => Controllers::PIDS,
            File::IoStat | File::IoWeight => Controllers::IO,
            _ => Controllers::NONE,
        }
    }

    /// Whether who a group is handed to may write to the file, rather than
    /// only who handed it out, whose limits it must not change.
    pub fn is_delegated(self) -> bool {
        matches!(
            self,
            File::Procs
                | File::Threads
                | File::SubtreeControl
                | File::MemoryOomGroup
                | File::MemoryReclaim
        )
    }

    /// Whether the root has the file. It has none about what can only be
    /// done to a part of the system.
    fn in_root(self) -> bool {
        match self {
            File::Events | File::Freeze | File::Kill | File::Type => false,
            File::CpusetCpusEffective | File::CpusetMemsEffective | File::IoStat => true,
            _ => self.controller().is_empty(),
        }
    }
}

/// What a write asks of the processes of the group and below it, beyond
/// what the tree keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Nothing,
    /// [`Tree::freezing`] may have changed.
    Freeze,
    Kill,
    /// The children have the first controllers from now on, and the second
    /// ones no more.
    Control(Controllers, Controllers),
    /// [`Tree::cpu`] says something else.
    Cpu,
    /// [`Tree::cpus`] says something else.
    Cpus,
    /// [`Tree::memory`] says something else.
    Memory,
    /// So many pages are to be taken back.
    Reclaim(u64),
}

impl<T: Clone> Tree<T> {
    /// Whether group `id` has `file` now.
    pub fn has(&self, id: Id, file: File) -> bool {
        let Ok(_) = self.live(id) else {
            return false;
        };
        (id != ROOT || file.in_root()) && self.controllers(id).contains(file.controller())
    }

    /// What `file` of group `id` says. `None` for the lists of members and
    /// for what they use, which the tree does not know, and `EINVAL` for a
    /// file that says nothing.
    pub fn read(&self, id: Id, file: File) -> Result<Option<String>> {
        if !self.has(id, file) {
            return Err(Errno::ENODEV);
        }
        let group = self.group(id);
        let limit = |limit: i32| match limit {
            i32::MAX => "max\n".into(),
            limit => format!("{limit}\n"),
        };
        Ok(Some(match file {
            File::Controllers => self.controllers(id).line(),
            File::Events => format!(
                "populated {}\nfrozen {}\n",
                u8::from(group.populated()),
                u8::from(group.frozen)
            ),
            File::Freeze => format!("{}\n", u8::from(group.freeze)),
            File::Kill | File::MemoryReclaim => return Err(Errno::EINVAL),
            File::MaxDepth => limit(group.max_depth),
            File::MaxDescendants => limit(group.max_descendants),
            File::Pressure
            | File::CpuPressure
            | File::MemoryPressure
            | File::IoPressure
            | File::Procs
            | File::Threads
            | File::CpuStat
            | File::IoStat
            | File::MemoryCurrent
            | File::MemoryPeak
            | File::MemoryStat
            | File::MemorySwapCurrent
            | File::MemorySwapEvents
            | File::MemorySwapPeak => return Ok(None),
            File::Stat => self.stat(id),
            File::SubtreeControl => group.subtree_control.line(),
            File::Type => self.kind(id).into(),
            File::CpuMax => group.cpu.limit.line(),
            File::CpuWeight => format!("{}\n", group.cpu.weight()),
            File::CpuWeightNice => format!("{}\n", group.cpu.nice()),
            File::CpusetCpus
            | File::CpusetCpusEffective
            | File::CpusetCpusExclusive
            | File::CpusetCpusExclusiveEffective
            | File::CpusetCpusPartition
            | File::CpusetMems
            | File::CpusetMemsEffective => self.read_cpuset(id, file),
            File::MemoryEvents => group.memory.events.text(),
            File::MemoryEventsLocal => group.memory.local_events.text(),
            File::MemoryHigh => memory::line(group.memory.settings.high),
            File::MemoryLow => memory::line(group.memory.settings.low),
            File::MemoryMin => memory::line(group.memory.settings.min),
            File::MemoryMax => memory::line(group.memory.settings.max),
            File::MemorySwapMax => memory::line(group.memory.settings.swap_max),
            File::MemoryOomGroup => format!("{}\n", u8::from(group.memory.settings.whole)),
            File::IoWeight => group.io.text(),
            File::PidsCurrent => format!("{}\n", group.pids.current),
            File::PidsEvents => format!("max {}\n", group.pids.events),
            File::PidsEventsLocal => format!("max {}\n", group.pids.local_events),
            File::PidsMax if group.pids.max == PIDS_MAX => "max\n".into(),
            File::PidsMax => format!("{}\n", group.pids.max),
            File::PidsPeak => format!("{}\n", group.pids.peak),
        }))
    }

    fn stat(&self, id: Id) -> String {
        let below = self.downward(id);
        let group = self.group(id);
        let mut text = format!("nr_descendants {}\n", group.descendants);
        for (controller, name) in self.available.named() {
            let with = |&&id: &&Id| self.controllers(id).contains(controller);
            let count = below.iter().filter(with).count();
            let _ = writeln!(text, "nr_subsys_{name} {count}");
        }
        let _ = writeln!(text, "nr_dying_descendants {}", group.removed_descendants);
        for (_, name) in self.available.named() {
            let _ = writeln!(text, "nr_dying_subsys_{name} 0");
        }
        text
    }

    /// Writes `data` to `file` of group `id`. The caller moves processes
    /// itself, with what [`member`] reads from the lists of members.
    pub fn write(&mut self, id: Id, file: File, data: &[u8]) -> Result<Effect> {
        if !self.has(id, file) {
            return Err(Errno::ENODEV);
        }
        let text = trimmed(data)?;
        let limit = || match text {
            "max" => Ok(i32::MAX),
            text => match int(text)? {
                limit if limit < 0 => Err(Errno::ERANGE),
                limit => Ok(limit),
            },
        };
        match file {
            File::Freeze => {
                let freeze = match int(text)? {
                    0 => false,
                    1 => true,
                    _ => return Err(Errno::ERANGE),
                };
                self.set_freeze(id, freeze);
                return Ok(Effect::Freeze);
            }
            File::Kill if int(text)? == 1 => {
                for id in self.downward(id) {
                    self.group_mut(id).kills += 1;
                }
                return Ok(Effect::Kill);
            }
            File::Kill => return Err(Errno::ERANGE),
            File::MaxDepth => self.group_mut(id).max_depth = limit()?,
            File::MaxDescendants => self.group_mut(id).max_descendants = limit()?,
            File::SubtreeControl => {
                let (enabled, disabled) = self.set_subtree_control(id, text)?;
                return Ok(Effect::Control(enabled, disabled));
            }
            File::CpuMax => {
                let limit = &mut self.group_mut(id).cpu.limit;
                *limit = limit.parse(text)?;
                return Ok(Effect::Cpu);
            }
            File::CpuWeight => {
                self.group_mut(id).cpu.set_weight(text)?;
                return Ok(Effect::Cpu);
            }
            File::CpuWeightNice => {
                self.group_mut(id).cpu.set_nice(text)?;
                return Ok(Effect::Cpu);
            }
            _ if file.controller() == Controllers::CPUSET => {
                return Ok(match self.write_cpuset(id, file, text)? {
                    true => Effect::Cpus,
                    false => Effect::Nothing,
                });
            }
            File::MemoryHigh => {
                self.group_mut(id).memory.settings.high = memory::limit(text)?;
                return Ok(Effect::Memory);
            }
            File::MemoryLow => {
                self.group_mut(id).memory.settings.low = memory::limit(text)?;
                return Ok(Effect::Memory);
            }
            File::MemoryMin => {
                self.group_mut(id).memory.settings.min = memory::limit(text)?;
                return Ok(Effect::Memory);
            }
            File::MemoryMax => {
                self.group_mut(id).memory.settings.max = memory::limit(text)?;
                return Ok(Effect::Memory);
            }
            File::MemorySwapMax => {
                self.group_mut(id).memory.settings.swap_max = memory::limit(text)?;
                return Ok(Effect::Memory);
            }
            File::MemoryOomGroup => {
                self.group_mut(id).memory.settings.whole = match int(text)? {
                    0 => false,
                    1 => true,
                    _ => return Err(Errno::EINVAL),
                };
            }
            // Whether there is such a disk is for the caller to say.
            File::IoWeight => self.group_mut(id).io.set(io::setting(text)?),
            // What it says changes for who writes to it alone.
            File::MemoryPeak | File::MemorySwapPeak => {}
            File::MemoryReclaim => return Ok(Effect::Reclaim(memory::amount(text)?)),
            // Groups of threads are the one other type there is.
            File::Type if text == "threaded" => return Err(Errno::EOPNOTSUPP),
            File::PidsMax => {
                let max = match text {
                    "max" => PIDS_MAX,
                    text => integer(text)?,
                };
                if !(0..=PIDS_MAX).contains(&max) || max == PIDS_MAX && text != "max" {
                    return Err(Errno::EINVAL);
                }
                self.group_mut(id).pids.max = max;
            }
            _ => return Err(Errno::EINVAL),
        }
        Ok(Effect::Nothing)
    }
}

/// The process or thread a write to a list of members names; 0 is the
/// writer.
pub fn member(data: &[u8]) -> Result<i32> {
    int(trimmed(data)?)
        .ok()
        .filter(|&pid| pid >= 0)
        .ok_or(Errno::EINVAL)
}
