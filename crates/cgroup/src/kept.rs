//! A hierarchy on its way from one kernel to the next, one group at a time.
//!
//! What somebody set and what was counted so far goes along as it is. Who is
//! in a group does not: the next kernel counts the processes as they come,
//! as it does for a move. A group that is frozen is so without them, and
//! each counts as one that rests.

use alloc::vec::Vec;

use abi::Errno;

use super::{
    cpu,
    cpuset::{Asked, Cpuset},
    io::Weights,
    memory::{self, Events},
    Controllers, Id, Result, Tree, PIDS_MAX, ROOT,
};

/// A group without those in it, and without its name and its
/// [weights](Tree::io_weights) for disks, which take memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    pub id: Id,
    /// `None` only for the root.
    pub parent: Option<Id>,
    /// Nothing names the group any more, but something is counted in it.
    pub is_removed: bool,
    /// The controllers the group gives its children.
    pub subtree_control: Controllers,
    pub max_depth: i32,
    pub max_descendants: i32,
    /// What `cgroup.freeze` says.
    pub freeze: bool,
    pub cpu: cpu::Settings,
    pub cpuset: Asked,
    pub memory: memory::Settings,
    /// How often each [`memory::Event`] happened to the group and those below
    /// it, and to it alone.
    pub memory_events: [u64; memory::EVENTS],
    pub own_memory_events: [u64; memory::EVENTS],
    pub pids: Pids,
}

/// What the `pids` controller has of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pids {
    /// What `pids.max` says, if that is a number.
    pub max: Option<u32>,
    pub peak: u64,
    /// How often a fork failed for the limit of the group or of one below it,
    /// and for its own.
    pub events: u64,
    pub own_events: u64,
}

impl<T: Clone> Tree<T> {
    /// The number of the last group that somebody made, which may be gone.
    pub fn last(&self) -> Id {
        self.next - 1
    }

    /// The group with the next number after `id`. None is above one that comes
    /// before it.
    pub fn after(&self, id: Id) -> Option<Id> {
        let (&next, _) = self.groups.range(id + 1..).next()?;
        Some(next)
    }

    /// The name of group `id` in the one above it, also once it is removed.
    pub fn name(&self, id: Id) -> &[u8] {
        &self.group(id).name
    }

    /// What the next kernel makes group `id` of, with its [name](Tree::name).
    /// This takes no memory.
    pub fn kept(&self, id: Id) -> Kept {
        let group = self.group(id);
        let pids = &group.pids;
        Kept {
            id,
            parent: group.parent,
            is_removed: group.removed,
            subtree_control: group.subtree_control,
            max_depth: group.max_depth,
            max_descendants: group.max_descendants,
            freeze: group.freeze,
            cpu: group.cpu,
            cpuset: group.cpuset.asked(),
            memory: group.memory.settings,
            memory_events: group.memory.events.0,
            own_memory_events: group.memory.local_events.0,
            pids: Pids {
                max: u32::try_from(pids.max).ok().filter(|_| pids.max < PIDS_MAX),
                peak: pids.peak,
                events: pids.events,
                own_events: pids.local_events,
            },
        }
    }

    /// Whether nothing is under way in group `id`: no fork that puts its child
    /// there.
    pub fn is_at_rest(&self, id: Id) -> bool {
        self.group(id).starting == 0
    }

    /// How many [hold](Tree::hold) group `id`. The next kernel has them hold it
    /// again.
    pub fn viewpoints(&self, id: Id) -> u32 {
        self.group(id).viewpoints
    }

    /// Whether each thread of group `id` rests if the group is to. Another
    /// kernel has them rest from its start and tells nobody of a change.
    pub fn is_settled(&self, id: Id) -> bool {
        self.group(id).frozen || !self.freezing(id)
    }

    /// Has no group get a number up to `last`, the [`Tree::last`] of another
    /// kernel.
    pub fn go_on_after(&mut self, last: Id) {
        self.next = self.next.max(last + 1);
    }

    /// Goes on with a group of another kernel, under its `name`. The
    /// root is there already and keeps its own. They come in the order of
    /// [`Tree::after`], before anybody is in one: `EINVAL` for one that has no
    /// place then.
    pub fn go_on(&mut self, kept: Kept, name: Vec<u8>, handle: T) -> Result<()> {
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
        match parent {
            None if id == ROOT && !is_removed && !freeze => {}
            None => return Err(Errno::EINVAL),
            Some(_) if id < self.next => return Err(Errno::EINVAL),
            Some(parent) => {
                self.next = id;
                self.put(parent, name, handle, is_removed, freeze)?;
            }
        }
        if !self.controllers(id).contains(subtree_control) {
            return Err(Errno::EINVAL);
        }
        let group = self.group_mut(id);
        group.subtree_control = subtree_control;
        group.max_depth = max_depth;
        group.max_descendants = max_descendants;
        group.cpu = cpu;
        group.memory = memory::Memory {
            settings: memory,
            events: Events(memory_events),
            local_events: Events(own_memory_events),
        };
        group.pids = super::Pids {
            current: 0,
            peak: pids.peak,
            max: pids.max.map_or(PIDS_MAX, i64::from),
            events: pids.events,
            local_events: pids.own_events,
        };
        if id != ROOT {
            group.cpuset = Cpuset::asking(cpuset);
            self.share_cpus(id);
        }
        Ok(())
    }

    /// Has group `id` go on with the `weights` of another kernel, for disks that
    /// are there.
    pub fn go_on_with_weights(&mut self, id: Id, mut weights: Weights) {
        weights.disks.sort_unstable();
        self.group_mut(id).io = weights;
    }

    /// Makes a group below `parent` with nobody in it, where it rests if it is
    /// to `freeze`.
    fn put(
        &mut self,
        parent: Id,
        name: Vec<u8>,
        handle: T,
        is_removed: bool,
        freeze: bool,
    ) -> Result<()> {
        let above = self.groups.get(&parent).ok_or(Errno::EINVAL)?;
        if !is_removed && (above.removed || above.children.contains_key(&name)) {
            return Err(Errno::EINVAL);
        }
        let freezing = above.freezing || freeze;
        let id = self.insert(handle, Some(parent), name.clone(), freezing);
        let group = self.group_mut(id);
        group.freeze = freeze;
        group.removed = is_removed;
        if is_removed {
            self.change_upward(parent, |above| above.removed_descendants += 1);
            return Ok(());
        }
        self.group_mut(parent).children.insert(name, id);
        self.change_upward(parent, |above| above.descendants += 1);
        if !freezing {
            self.group_mut(parent).thawed_children += 1;
            self.settle(parent);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::BTreeMap, string::ToString};

    use super::*;
    use crate::{file::File, memory::Event, Members};

    const ALL: Controllers = Controllers::CPU
        .with(Controllers::MEMORY)
        .with(Controllers::PIDS)
        .with(Controllers::CPUSET)
        .with(Controllers::IO);
    const CPUS: u64 = 0b1111;

    fn tree() -> Tree<Id> {
        Tree::new(ROOT, ALL).with_cpus(CPUS)
    }

    /// What is written to the files, with what each takes and refuses.
    const WRITES: [(File, &[&str]); 22] = [
        (
            File::SubtreeControl,
            &[
                "+cpu", "-cpu", "+memory", "-memory", "+pids", "+cpuset", "-cpuset", "+io", "-io",
            ],
        ),
        (File::MaxDepth, &["max", "0", "3"]),
        (File::MaxDescendants, &["max", "0", "12"]),
        (File::Freeze, &["0", "1"]),
        (File::Kill, &["1"]),
        (File::CpuMax, &["max", "20000 50000", "3000 1000000"]),
        (File::CpuWeight, &["1", "77", "10000"]),
        (File::CpuWeightNice, &["-20", "3"]),
        (File::CpusetCpus, &["", "0", "1-2", "3"]),
        (File::CpusetMems, &["", "0"]),
        (File::CpusetCpusExclusive, &["", "1", "2-3"]),
        (File::CpusetCpusPartition, &["member", "root", "isolated"]),
        (File::MemoryMax, &["max", "8192", "1G"]),
        (File::MemoryHigh, &["max", "4096", "1M"]),
        (File::MemoryMin, &["0", "64K"]),
        (File::MemoryLow, &["0", "max"]),
        (File::MemorySwapMax, &["0", "max", "1M"]),
        (File::MemoryOomGroup, &["0", "1"]),
        (File::MemoryReclaim, &["1M"]),
        (File::PidsMax, &["max", "0", "4", "4194304"]),
        (
            File::IoWeight,
            &["7", "default 300", "8:16 20", "8:0 30", "8:16 default"],
        ),
        (File::Type, &["threaded"]),
    ];

    const EVENTS: [Event; 6] = [
        Event::Low,
        Event::High,
        Event::Max,
        Event::Out,
        Event::Kill,
        Event::KillWhole,
    ];

    #[derive(Clone, Copy, Debug)]
    enum Step {
        Make(Id, usize),
        Remove(Id),
        /// Everybody in the group ends, and nobody waits for them.
        Empty(Id),
        Write(Id, File, &'static str),
        Fork(Id),
        /// A process of the group ends, and is waited for or not.
        Exit(Id, bool),
        /// Somebody waits for one that ended there.
        Wait(Id),
        Move(Id, Id),
        Rest(Id, bool),
        Event(Id, Event),
    }

    /// A process that runs, or that nobody waited for.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Process {
        Runs { rests: bool },
        Ended,
    }

    /// Whoever keeps which process is where.
    #[derive(Clone, Default)]
    struct Everybody(Vec<(Id, Process)>);

    fn members(rests: bool) -> Members {
        Members {
            processes: 1,
            threads: 1,
            resting: rests.into(),
        }
    }

    impl Everybody {
        fn find(&self, id: Id, is: impl Fn(Process) -> bool) -> Option<usize> {
            let mut all = self.0.iter();
            all.position(|&(at, process)| at == id && is(process))
        }

        fn do_in(&mut self, tree: &mut Tree<Id>, step: Step) -> Result<()> {
            let runs = |process| process != Process::Ended;
            match step {
                Step::Make(above, name) => tree
                    .create(above, name.to_string().as_bytes(), |id| id)
                    .map(drop),
                Step::Remove(id) => {
                    let above = tree.kept(id).parent.ok_or(Errno::EPERM)?;
                    let name = tree.name(id).to_vec();
                    tree.remove(above, &name)
                }
                Step::Empty(id) => {
                    while self.find(id, runs).is_some() {
                        self.do_in(tree, Step::Exit(id, false))?;
                    }
                    Ok(())
                }
                Step::Write(id, file, text) => tree.write(id, file, text.as_bytes()).map(drop),
                Step::Fork(id) => {
                    tree.check_host(id)?;
                    tree.charge(id)?;
                    tree.join(id, members(false));
                    self.0.push((id, Process::Runs { rests: false }));
                    Ok(())
                }
                Step::Exit(id, is_waited_for) => {
                    let at = self.find(id, runs).ok_or(Errno::ESRCH)?;
                    let rests = self.0[at].1 == Process::Runs { rests: true };
                    tree.leave(id, members(rests));
                    match is_waited_for {
                        true => {
                            self.0.remove(at);
                            tree.uncharge(id, 1);
                        }
                        false => self.0[at].1 = Process::Ended,
                    }
                    Ok(())
                }
                Step::Wait(id) => {
                    let at = self.find(id, |process| !runs(process));
                    self.0.remove(at.ok_or(Errno::ECHILD)?);
                    tree.uncharge(id, 1);
                    Ok(())
                }
                Step::Move(from, to) => {
                    tree.check_host(to)?;
                    let at = self.find(from, runs).ok_or(Errno::ESRCH)?;
                    let rests = self.0[at].1 == Process::Runs { rests: true };
                    tree.leave(from, members(rests));
                    tree.charge_moved(to, 1);
                    tree.join(to, members(rests));
                    tree.uncharge(from, 1);
                    self.0[at].0 = to;
                    Ok(())
                }
                Step::Rest(id, rests) => {
                    let is_other = |process| process == Process::Runs { rests: !rests };
                    let at = self.find(id, is_other).ok_or(Errno::ESRCH)?;
                    tree.rest(id, rests);
                    self.0[at].1 = Process::Runs { rests };
                    Ok(())
                }
                Step::Event(id, event) => {
                    tree.count_memory_event(id, event);
                    Ok(())
                }
            }
        }
    }

    /// The same tree as the next kernel makes it, where everybody rests while
    /// that lasts and goes on as before.
    fn again(old: &Tree<Id>, everybody: &Everybody) -> Tree<Id> {
        let mut new = tree();
        let mut next = Some(ROOT);
        while let Some(id) = next {
            assert!(old.is_at_rest(id));
            let (kept, name) = (old.kept(id), old.name(id));
            new.go_on(kept.clone(), name.to_vec(), id).unwrap();
            assert_eq!((new.kept(id), new.name(id)), (kept, name));
            new.go_on_with_weights(id, old.io_weights(id).clone());
            next = old.after(id);
        }
        new.go_on_after(old.last());
        for &(id, process) in &everybody.0 {
            new.charge_moved(id, 1);
            if process != Process::Ended {
                new.join(id, members(true));
            }
        }
        for &(id, process) in &everybody.0 {
            if process == (Process::Runs { rests: false }) {
                new.rest(id, false);
            }
        }
        new.take_changed();
        new
    }

    /// All that anybody can see of a tree.
    fn seen(tree: &Tree<Id>) -> BTreeMap<Id, Vec<std::string::String>> {
        let of = |id: Id| {
            let files = File::all().map(|file| std::format!("{file:?}: {:?}", tree.read(id, file)));
            let mut all: Vec<_> = files.collect();
            let removed = tree.is_removed(id);
            all.push(std::format!("{:?} {removed}", tree.path(id, ROOT)));
            all.push(std::format!("{:?}", tree.above(id)));
            all.push(std::format!("{:?} {:?}", tree.cpu(id), tree.memory(id)));
            // Nobody runs in a group that is removed.
            let runs = (!removed).then(|| (tree.cpus(id), tree.freezing(id)));
            all.push(std::format!("{runs:?}"));
            all
        };
        let ids = core::iter::successors(Some(ROOT), |&id| tree.after(id));
        ids.map(|id| (id, of(id))).collect()
    }

    fn are_same(new: &Tree<Id>, old: &Tree<Id>) {
        let (new, old) = (seen(new), seen(old));
        assert!(new.keys().eq(old.keys()));
        for ((id, new), old) in new.iter().zip(old.values()) {
            for (new, old) in new.iter().zip(old) {
                assert_eq!(new, old, "of group {id}");
            }
        }
    }

    #[test]
    fn a_tree_goes_on_whatever_happened_to_it() {
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |below: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed % below as u64) as usize
        };
        let (mut done, mut most_removed) = (0, 0);
        for _ in 0..30 {
            let mut old = tree();
            let mut everybody = Everybody::default();
            // What the next kernel has, once there is one.
            let mut new = None;
            for number in 0..400 {
                let ids: Vec<Id> =
                    core::iter::successors(Some(ROOT), |&id| old.after(id)).collect();
                let live = |id: &&Id| !old.is_removed(**id);
                let live: Vec<Id> = ids.iter().filter(live).copied().collect();
                let id = live[random(live.len())];
                let step = match random(16) {
                    0..=2 if live.len() < 14 => Step::Make(id, random(4)),
                    3 => Step::Remove(id),
                    4 => Step::Empty(id),
                    5..=7 => {
                        let (file, texts) = WRITES[random(WRITES.len())];
                        Step::Write(id, file, texts[random(texts.len())])
                    }
                    8 | 9 => Step::Fork(id),
                    10 => Step::Exit(id, random(4) == 0),
                    11 => Step::Wait(ids[random(ids.len())]),
                    12 => Step::Move(id, live[random(live.len())]),
                    13 | 14 => Step::Rest(id, random(3) > 0),
                    _ => Step::Event(id, EVENTS[random(EVENTS.len())]),
                };
                let mut others = everybody.clone();
                let result = everybody.do_in(&mut old, step);
                done += usize::from(result.is_ok());
                let changed = old.take_changed();
                if let Some(new) = &mut new {
                    assert_eq!(others.do_in(new, step), result, "{step:?}");
                    assert_eq!(new.take_changed(), changed, "{step:?}");
                    are_same(new, &old);
                }
                if number % 40 == 39 {
                    let next = again(&old, &everybody);
                    are_same(&next, &old);
                    most_removed = most_removed.max(ids.len() - live.len());
                    new = Some(next);
                }
            }
        }
        // Otherwise it shows little.
        assert!(done > 4000 && most_removed > 2, "{done} {most_removed}");
    }

    #[test]
    fn a_group_that_has_no_place_is_refused() {
        let mut old = tree();
        old.write(ROOT, File::SubtreeControl, b"+cpu +memory")
            .unwrap();
        let above = old.create(ROOT, b"above", |id| id).unwrap();
        old.create(above, b"below", |id| id).unwrap();
        type Named = (Kept, Vec<u8>);
        let kept = [ROOT, 2, 3].map(|id| (old.kept(id), old.name(id).to_vec()));
        let given = |all: &[Named]| {
            let mut new = tree();
            all.iter()
                .cloned()
                .try_for_each(|(kept, name)| new.go_on(kept.clone(), name, kept.id))
        };
        assert_eq!(given(&kept), Ok(()));
        let with = |at: usize, change: fn(&mut Named)| {
            let mut kept = kept.clone();
            change(&mut kept[at]);
            given(&kept)
        };
        for (at, change) in [
            (0, (|(kept, _)| kept.parent = Some(1)) as fn(&mut Named)),
            (0, |(kept, _)| kept.is_removed = true),
            (0, |(kept, _)| kept.freeze = true),
            (1, |(kept, _)| kept.parent = None),
            (1, |(kept, _)| kept.parent = Some(3)),
            (1, |(kept, _)| kept.is_removed = true),
            (1, |(kept, _)| kept.id = 1),
            (2, |(kept, _)| kept.id = 2),
            (2, |(kept, name)| {
                kept.parent = Some(1);
                *name = b"above".to_vec();
            }),
            (2, |(kept, _)| kept.subtree_control = Controllers::CPU),
        ] {
            assert_eq!(with(at, change), Err(Errno::EINVAL), "{at}");
        }
        assert_eq!(
            given(&[kept[0].clone(), kept[2].clone()]),
            Err(Errno::EINVAL)
        );
    }
}
