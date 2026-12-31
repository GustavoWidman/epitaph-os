//! The controllers, which group may give them to its children, and what
//! that lets a group host.

use alloc::{string::String, vec::Vec};

use abi::Errno;

use super::{
    cpu::Settings,
    cpuset::Cpuset,
    file::File,
    io,
    memory::{self, Memory},
    Group, Id, Pids, Result, Tree, ROOT,
};

/// A set of controllers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Controllers(u8);

impl Controllers {
    pub const NONE: Controllers = Controllers(0);
    pub const CPU: Controllers = Controllers(1);
    pub const MEMORY: Controllers = Controllers(2);
    pub const PIDS: Controllers = Controllers(4);
    pub const CPUSET: Controllers = Controllers(8);
    pub const IO: Controllers = Controllers(16);
    /// How many there are.
    pub const COUNT: usize = 5;
    /// Each with its name, in the order Linux lists them.
    const NAMED: [(Controllers, &'static str); Controllers::COUNT] = [
        (Controllers::CPUSET, "cpuset"),
        (Controllers::CPU, "cpu"),
        (Controllers::IO, "io"),
        (Controllers::MEMORY, "memory"),
        (Controllers::PIDS, "pids"),
    ];
    /// The controllers that tell the threads of one process apart, so that
    /// a group's own processes may compete with its children.
    const THREADED: Controllers = Controllers::CPU
        .with(Controllers::PIDS)
        .with(Controllers::CPUSET);

    pub const fn with(self, other: Controllers) -> Controllers {
        Controllers(self.0 | other.0)
    }

    pub const fn without(self, other: Controllers) -> Controllers {
        Controllers(self.0 & !other.0)
    }

    pub const fn contains(self, other: Controllers) -> bool {
        self.0 & other.0 == other.0
    }

    const fn intersects(self, other: Controllers) -> bool {
        self.0 & other.0 != 0
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn names(self) -> impl Iterator<Item = &'static str> {
        self.named().map(|(_, name)| name)
    }

    /// Each controller of the set with its name.
    pub(crate) fn named(self) -> impl Iterator<Item = (Controllers, &'static str)> {
        Self::NAMED
            .into_iter()
            .filter(move |&(controller, _)| self.contains(controller))
    }

    /// The names on one line, which is empty without its end for none.
    pub(crate) fn line(self) -> String {
        let names: Vec<&str> = self.named().map(|(_, name)| name).collect();
        let mut line = names.join(" ");
        if !line.is_empty() {
            line.push('\n');
        }
        line
    }
}

impl<T> Group<T> {
    /// Whether the group could hold threads that its children share: its
    /// children hold nothing of their own, and no controller needs whole
    /// processes.
    fn may_share_threads(&self) -> bool {
        self.populated_children == 0
            && self
                .subtree_control
                .without(Controllers::THREADED)
                .is_empty()
    }

    /// Whether the group's own processes compete with its children for what
    /// a threaded controller gives.
    fn shares_threads(&self) -> bool {
        self.members.processes > 0 && self.subtree_control.intersects(Controllers::THREADED)
    }
}

impl<T: Clone> Tree<T> {
    /// The controllers group `id` may use and give on.
    pub fn controllers(&self, id: Id) -> Controllers {
        match self.group(id).parent {
            Some(parent) => self.group(parent).subtree_control,
            None => self.available,
        }
    }

    /// The nearest group to `id`, itself or one above it, that has
    /// `controller` and is not the root.
    pub fn nearest_with(&self, id: Id, controller: Controllers) -> Option<Id> {
        self.upward(id)
            .find(|&id| id != ROOT && self.controllers(id).contains(controller))
    }

    /// What group `id` gets of the CPUs.
    pub fn cpu(&self, id: Id) -> Settings {
        self.group(id).cpu
    }

    /// What group `id` may use of memory.
    pub fn memory(&self, id: Id) -> memory::Settings {
        self.group(id).memory.settings
    }

    /// The weights that `io.weight` of group `id` gives disks.
    pub fn io_weights(&self, id: Id) -> &io::Weights {
        &self.group(id).io
    }

    /// Drops the weights for `disk`, which is gone: another one may get its
    /// number.
    pub fn forget_disk(&mut self, disk: io::Disk) {
        for group in self.groups.values_mut() {
            group.io.forget(disk);
        }
    }

    /// The root has no memory.events file, but its totals include every
    /// group, even ones removed since an event.
    pub fn oom_kills(&self) -> u64 {
        self.group(ROOT).memory.events.kills()
    }

    /// Counts `event`, which happened to group `id`.
    pub fn count_memory_event(&mut self, id: Id, event: memory::Event) {
        let above: Vec<Id> = self.upward(id).filter(|&id| id != ROOT).collect();
        self.group_mut(ROOT).memory.events.count(event);
        self.group_mut(id).memory.local_events.count(event);
        self.change(id, File::MemoryEventsLocal);
        for id in above {
            self.group_mut(id).memory.events.count(event);
            self.change(id, File::MemoryEvents);
        }
    }

    /// The group that ends as a whole, with all below it, when a process of
    /// group `id` has to end for the limit of `limited`, itself or one
    /// above it: the topmost of them that asks for it.
    pub fn ends_whole(&self, id: Id, limited: Id) -> Option<Id> {
        let within = self.upward(id).take_while(|&id| id != ROOT);
        let mut found = None;
        for id in within {
            if self.group(id).memory.settings.whole {
                found = Some(id);
            }
            if id == limited {
                break;
            }
        }
        found
    }

    /// What `cgroup.type` says.
    pub(crate) fn kind(&self, id: Id) -> &'static str {
        if !self.may_host(id) {
            "domain invalid\n"
        } else if self.group(id).shares_threads() {
            "domain threaded\n"
        } else {
            "domain\n"
        }
    }

    /// Whether processes may be in group `id` at all: none above it shares
    /// its threads with it.
    fn may_host(&self, id: Id) -> bool {
        self.upward(id)
            .skip(1)
            .all(|above| above == ROOT || !self.group(above).shares_threads())
    }

    /// Whether a process may be put in group `id`. A group that gives its
    /// children a controller has no processes of its own, unless all it
    /// gives are threaded ones and the children have no processes.
    pub fn check_host(&self, id: Id) -> Result<()> {
        let group = self.live(id)?;
        if !self.may_host(id) {
            return Err(Errno::EOPNOTSUPP);
        }
        let shares = id == ROOT || group.may_share_threads();
        if !shares && !group.subtree_control.is_empty() {
            return Err(Errno::EBUSY);
        }
        Ok(())
    }

    /// Whether group `id` may come to give `controllers` to its children.
    fn check_enable(&self, id: Id, controllers: Controllers) -> Result<()> {
        if controllers.is_empty() {
            return Ok(());
        }
        if !self.may_host(id) {
            return Err(Errno::EOPNOTSUPP);
        }
        if id == ROOT {
            return Ok(());
        }
        let group = self.group(id);
        if !controllers.without(Controllers::THREADED).is_empty() {
            if group.shares_threads() {
                return Err(Errno::EOPNOTSUPP);
            }
        } else if group.may_share_threads() {
            return Ok(());
        }
        if group.members.processes > 0 {
            return Err(Errno::EBUSY);
        }
        Ok(())
    }

    /// A write to `cgroup.subtree_control`: names after `+` and `-`.
    /// Returns the controllers that are new to the children, and those they
    /// have no more.
    pub(crate) fn set_subtree_control(
        &mut self,
        id: Id,
        text: &str,
    ) -> Result<(Controllers, Controllers)> {
        let (mut enable, mut disable) = (Controllers::NONE, Controllers::NONE);
        for word in text.split(' ').filter(|word| !word.is_empty()) {
            let (on, name) = match word.split_at_checked(1) {
                Some(("+", name)) => (true, name),
                Some(("-", name)) => (false, name),
                _ => return Err(Errno::EINVAL),
            };
            let (controller, _) = self
                .available
                .named()
                .find(|&(_, known)| known == name)
                .ok_or(Errno::EINVAL)?;
            if on {
                enable = enable.with(controller);
                disable = disable.without(controller);
            } else {
                disable = disable.with(controller);
                enable = enable.without(controller);
            }
        }
        let group = self.live(id)?;
        let given = group.subtree_control;
        enable = enable.without(given);
        disable = Controllers(disable.0 & given.0);
        if !self.controllers(id).contains(enable) {
            return Err(Errno::ENOENT);
        }
        let used = |controllers: Controllers| {
            group
                .children
                .values()
                .any(|&child| self.group(child).subtree_control.intersects(controllers))
        };
        if used(disable) {
            return Err(Errno::EBUSY);
        }
        self.check_enable(id, enable)?;
        let children: Vec<Id> = group.children.values().copied().collect();
        self.group_mut(id).subtree_control = given.with(enable).without(disable);
        let changed = enable.with(disable);
        for child in children {
            let group = self.group_mut(child);
            if changed.contains(Controllers::PIDS) {
                group.pids = Pids::new(group.pids.current);
            }
            if changed.contains(Controllers::CPU) {
                group.cpu = Settings::DEFAULT;
            }
            if changed.contains(Controllers::MEMORY) {
                group.memory = Memory::new();
            }
            if changed.contains(Controllers::IO) {
                group.io = io::Weights::NEW;
            }
            if changed.contains(Controllers::CPUSET) {
                group.cpuset = Cpuset::with(group.cpuset.effective());
                self.share_cpus(child);
            }
        }
        Ok((enable, disable))
    }
}
