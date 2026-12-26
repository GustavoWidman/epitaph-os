//! Which CPUs and memory nodes a group may use: the `cpuset` controller.
//!
//! What a group asks for is only ever a part of what the group above it has.
//! A group that asks for nothing, or for nothing that the one above has, uses
//! all of that.

use alloc::{format, string::String};

use abi::Errno;

use super::{File, Group, Id, Result, Tree, ROOT};

/// How many memory nodes a list can name. There is one.
const NODES: u32 = 64;
const NODE: u64 = 1;

/// What `cpuset.cpus.partition` was last asked to be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Partition {
    Member,
    Root,
    Isolated,
}

/// What the files `cpuset.cpus`, `cpuset.mems`, `cpuset.cpus.exclusive` and
/// `cpuset.cpus.partition` were told. Sets have a bit for each CPU or node and
/// are empty at first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Asked {
    pub cpus: u64,
    pub mems: u64,
    pub exclusive: u64,
    pub partition: Partition,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Cpuset {
    cpus: u64,
    mems: u64,
    exclusive: u64,
    /// What there is of those.
    effective: u64,
    effective_exclusive: u64,
    partition: Partition,
}

impl Cpuset {
    pub(crate) const fn with(effective: u64) -> Cpuset {
        Cpuset {
            cpus: 0,
            mems: 0,
            exclusive: 0,
            effective,
            effective_exclusive: 0,
            partition: Partition::Member,
        }
    }

    /// One that asks for the same as another did. What there is of that comes
    /// with [`Tree::share_cpus`].
    pub(crate) const fn asking(asked: Asked) -> Cpuset {
        Cpuset {
            cpus: asked.cpus,
            mems: asked.mems,
            exclusive: asked.exclusive,
            partition: asked.partition,
            ..Cpuset::with(0)
        }
    }

    pub(crate) const fn asked(&self) -> Asked {
        Asked {
            cpus: self.cpus,
            mems: self.mems,
            exclusive: self.exclusive,
            partition: self.partition,
        }
    }

    pub(crate) const fn effective(&self) -> u64 {
        self.effective
    }

    /// The CPUs that would be the group's alone if it were a partition.
    const fn claim(&self) -> u64 {
        match self.exclusive {
            0 => self.cpus,
            exclusive => exclusive,
        }
    }

    /// Whether the group may not have its exclusive CPUs next to `other`,
    /// directly below the same one: some are exclusive there too, or they are
    /// all that the other asks for.
    const fn conflicts(&self, other: &Cpuset) -> bool {
        self.exclusive & other.exclusive != 0
            || other.cpus != 0 && other.cpus & !self.exclusive == 0
    }
}

impl<T: Clone> Tree<T> {
    /// Has the machine's CPUs be `cpus`, a bit for each. No group may have
    /// asked for some before.
    pub fn with_cpus(mut self, cpus: u64) -> Tree<T> {
        self.group_mut(ROOT).cpuset = Cpuset {
            effective_exclusive: cpus,
            ..Cpuset::with(cpus)
        };
        self
    }

    /// The CPUs that the threads of group `id` may use, a bit for each. There
    /// is always one.
    pub fn cpus(&self, id: Id) -> u64 {
        self.group(id).cpuset.effective
    }

    /// Works out what group `id` and those below it have. Reports whether
    /// the CPUs of one changed.
    pub(crate) fn share_cpus(&mut self, id: Id) -> bool {
        let mut changed = false;
        for id in self.downward(id) {
            let Some(parent) = self.group(id).parent else {
                continue;
            };
            let above = self.group(parent).cpuset;
            let own = &mut self.group_mut(id).cpuset;
            let effective = match own.cpus & above.effective {
                0 => above.effective,
                some => some,
            };
            changed |= effective != own.effective;
            own.effective = effective;
            own.effective_exclusive = own.exclusive & above.effective_exclusive;
        }
        changed
    }

    /// Every other group directly below the one that `id` is in.
    fn siblings(&self, id: Id) -> impl Iterator<Item = &Group<T>> {
        let parent = self.group(id).parent.map(|parent| self.group(parent));
        let children = parent
            .into_iter()
            .flat_map(|parent| parent.children.values());
        children
            .filter(move |&&child| child != id)
            .map(|&child| self.group(child))
    }

    /// What `file` of group `id`, one of the controller's, says.
    pub(crate) fn read_cpuset(&self, id: Id, file: File) -> String {
        let cpuset = &self.group(id).cpuset;
        let set = match file {
            File::CpusetCpus => cpuset.cpus,
            File::CpusetCpusEffective => cpuset.effective,
            File::CpusetCpusExclusive => cpuset.exclusive,
            File::CpusetCpusExclusiveEffective => cpuset.effective_exclusive,
            File::CpusetMems => cpuset.mems,
            File::CpusetMemsEffective => NODE,
            _ => return self.partition(id),
        };
        list(set)
    }

    /// Writes `text` to `file` of group `id`, one of the controller's. Reports
    /// whether the CPUs of a group changed.
    pub(crate) fn write_cpuset(&mut self, id: Id, file: File, text: &str) -> Result<bool> {
        let (cpus, own) = (self.cpus(ROOT), self.group(id).cpuset);
        let mut new = own;
        match file {
            File::CpusetCpus => {
                new.cpus = parse(text, u64::BITS - cpus.leading_zeros(), cpus)?;
            }
            File::CpusetMems => {
                new.mems = parse(text, NODES, NODE)?;
            }
            File::CpusetCpusExclusive => {
                new.exclusive = parse(text, u64::BITS - cpus.leading_zeros(), cpus)?;
                let mut others = self.siblings(id);
                if new.exclusive != own.exclusive
                    && others.any(|other| new.conflicts(&other.cpuset))
                {
                    return Err(Errno::EINVAL);
                }
            }
            File::CpusetCpusPartition => {
                new.partition = match text {
                    "member" => Partition::Member,
                    "root" => Partition::Root,
                    "isolated" => Partition::Isolated,
                    _ => return Err(Errno::EINVAL),
                };
                if new.partition != own.partition {
                    self.change(id, file);
                }
            }
            _ => return Err(Errno::EINVAL),
        }
        self.group_mut(id).cpuset = new;
        Ok(self.share_cpus(id))
    }

    /// What `cpuset.cpus.partition` says. No group gets CPUs that the others
    /// do not have, so one that asks to be a partition is an invalid one, as
    /// Linux has them, for the reason Linux gives if it would refuse too.
    fn partition(&self, id: Id) -> String {
        let group = self.group(id);
        let cpuset = &group.cpuset;
        let kind = match cpuset.partition {
            Partition::Member => return "member\n".into(),
            Partition::Root => "root",
            Partition::Isolated => "isolated",
        };
        let claim = cpuset.claim();
        let shared = self
            .siblings(id)
            .any(|other| claim & other.cpuset.claim() != 0);
        let reason = if shared {
            "Cpu list in cpuset.cpus not exclusive"
        } else if claim == 0 {
            "cpuset.cpus and cpuset.cpus.exclusive are empty"
        } else if group.parent != Some(ROOT) && cpuset.effective_exclusive == 0 {
            "Invalid cpu list in cpuset.cpus.exclusive"
        } else {
            "Parent unable to distribute cpu downstream"
        };
        format!("{kind} invalid ({reason})\n")
    }
}

/// `set` as numbers and ranges on one line: `0-2,5`.
pub fn list(set: u64) -> String {
    let mut line = String::new();
    let mut left = set;
    while left != 0 {
        let first = left.trailing_zeros();
        let last = first + (left >> first).trailing_ones() - 1;
        if !line.is_empty() {
            line.push(',');
        }
        line += &match first == last {
            true => format!("{first}"),
            false => format!("{first}-{last}"),
        };
        left = left
            .checked_shr(last + 1)
            .map_or(0, |left| left << (last + 1));
    }
    line.push('\n');
    line
}

/// The set that `text` lists: numbers and ranges with commas or blanks
/// between them. `N` is the highest number there can be, `all` every one, and
/// `:2/4` after a range has only the first two of every four. `ERANGE` for a
/// number of `bits` or more, and `EINVAL` for one that is not `known`.
fn parse(text: &str, bits: u32, known: u64) -> Result<u64> {
    let mut set = 0;
    let separates = |c: char| c == ',' || c == '\u{b}' || c.is_ascii_whitespace();
    for region in text.split(separates).filter(|region| !region.is_empty()) {
        let (range, pattern) = match region.split_once(':') {
            Some((range, pattern)) => (range, Some(pattern)),
            None => (region, None),
        };
        let number = |text: &str| match text {
            "N" => Ok(bits - 1),
            text if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) => {
                Err(Errno::EINVAL)
            }
            text => text.parse().map_err(|_| Errno::EOVERFLOW),
        };
        let (first, last) = match range.split_once('-') {
            _ if range.eq_ignore_ascii_case("all") => (0, bits - 1),
            Some((first, last)) => (number(first)?, number(last)?),
            // Only a range has a pattern.
            None if pattern.is_some() => return Err(Errno::EINVAL),
            None => (number(range)?, number(range)?),
        };
        let (used, of) = match pattern {
            Some(pattern) => {
                let (used, of) = pattern.split_once('/').ok_or(Errno::EINVAL)?;
                (number(used)?, number(of)?)
            }
            None => (1, 1),
        };
        if first > last || of == 0 || used > of {
            return Err(Errno::EINVAL);
        }
        if last >= bits {
            return Err(Errno::ERANGE);
        }
        for bit in (first..=last).filter(|bit| (bit - first) % of < used) {
            set |= 1 << bit;
        }
    }
    match set & !known {
        0 => Ok(set),
        _ => Err(Errno::EINVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_have_ranges_and_say_nothing_of_none() {
        assert_eq!(list(0), "\n");
        assert_eq!(list(1), "0\n");
        assert_eq!(list(0b1011_0111), "0-2,4-5,7\n");
        assert_eq!(list(1 << 63 | 1 << 62 | 1), "0,62-63\n");
        assert_eq!(list(u64::MAX), "0-63\n");
    }

    #[test]
    fn lists_are_taken_as_linux_takes_them() {
        let four = |text| parse(text, 4, 0b1111);
        for (text, set) in [
            ("", 0),
            ("0", 1),
            ("3,1", 0b1010),
            (" 0-1 ,,\t3", 0b1011),
            ("0-N", 0b1111),
            ("N", 0b1000),
            ("all", 0b1111),
            ("ALL:1/2", 0b0101),
            ("0-3:2/3", 0b1011),
            ("1-2:0/1", 0),
        ] {
            assert_eq!(four(text), Ok(set), "{text}");
        }
        for (text, errno) in [
            ("4", Errno::ERANGE),
            ("0-4", Errno::ERANGE),
            ("2-1", Errno::EINVAL),
            ("a", Errno::EINVAL),
            ("-1", Errno::EINVAL),
            ("1-", Errno::EINVAL),
            ("0x1", Errno::EINVAL),
            ("1:1/1", Errno::EINVAL),
            ("0-3:1", Errno::EINVAL),
            ("0-3:1/0", Errno::EINVAL),
            ("0-3:3/2", Errno::EINVAL),
            ("4294967296", Errno::EOVERFLOW),
        ] {
            assert_eq!(four(text), Err(errno), "{text}");
        }
        assert_eq!(parse("1", 4, 0b1101), Err(Errno::EINVAL));
        assert_eq!(parse("63", 64, u64::MAX), Ok(1 << 63));
    }
}
