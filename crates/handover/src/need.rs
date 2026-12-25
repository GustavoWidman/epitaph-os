//! How much memory the next kernel needs to go on with programs, which the
//! one before counts while it can still refuse.

use alloc::vec::Vec;
use core::ops::Range;

use crate::{
    parts::{Contents, Owner, Run, RunMarks},
    Record,
};

/// What the next kernel takes to make each, in bytes.
pub struct Costs {
    /// What it makes once, however many there are.
    pub once: u64,
    pub thread: u64,
    pub process: u64,
    pub mapping: u64,
    pub file: u64,
    /// A descriptor that a table has room for. It has that up to a power of
    /// two above its highest number.
    pub descriptor: u64,
    /// One of the other groups in credentials.
    pub group: u64,
    /// A signal that waits.
    pub signal: u64,
    /// Pages in a row of a file, or that several address spaces have.
    pub run: u64,
    /// A page of memory that a program shares.
    pub shared_page: u64,
    /// A table of pages.
    pub table: u64,
}

/// By how many bits of the number of a page the tables of each level differ,
/// but for the one at the top.
const LEVELS: [u32; 3] = [9, 18, 27];

impl Record {
    /// The bytes that a kernel takes to make the programs, besides the pages
    /// that they have.
    pub fn bytes_to_go_on(&self, costs: &Costs) -> u64 {
        let mappings: usize = self.spaces.iter().map(|space| space.mappings.len()).sum();
        let of_processes = self.processes.iter().map(|process| &process.pending);
        let of_threads = self.threads.iter().map(|thread| &thread.pending);
        let signals: usize = of_processes.chain(of_threads).map(Vec::len).sum();
        let groups: usize = self.credentials.iter().map(|own| own.others.len()).sum();
        let descriptors = self.descriptors.iter().map(|table| {
            let last = table.descriptors.last();
            last.map_or(0, |last| (u64::from(last.number) + 1).next_power_of_two())
        });
        let (mut runs, mut shared) = (0, 0);
        for part in &self.runs {
            match self.is_shared_memory(&part.owner) {
                true => {
                    shared += part
                        .runs
                        .iter()
                        .map(|run| u64::from(run.count))
                        .sum::<u64>()
                }
                false => {
                    runs += part
                        .runs
                        .iter()
                        .filter(|run| listed(&part.owner, run))
                        .count()
                }
            }
        }
        let tables = self.spaces.iter().map(|space| {
            let own = Owner::Space(space.number);
            let runs = self.runs.iter().filter(move |runs| runs.owner == own);
            tables(runs.flat_map(|runs| &runs.runs))
        });
        costs.once
            + self.threads.len() as u64 * costs.thread
            + self.processes.len() as u64 * costs.process
            + mappings as u64 * costs.mapping
            + self.files.len() as u64 * costs.file
            + descriptors.sum::<u64>() * costs.descriptor
            + groups as u64 * costs.group
            + signals as u64 * costs.signal
            + runs as u64 * costs.run
            + shared * costs.shared_page
            + tables.sum::<u64>() * costs.table
    }

    /// Whether `owner` is memory without a file. The objects are in the order
    /// of their numbers.
    fn is_shared_memory(&self, owner: &Owner) -> bool {
        let Owner::Object(number) = *owner else {
            return false;
        };
        let at = self.objects.binary_search_by_key(&number, |own| own.number);
        at.is_ok_and(|at| matches!(self.objects[at].contents, Contents::Memory(_)))
    }
}

/// Whether the next kernel keeps a list with `run`, and not only the entries of
/// page tables.
fn listed(owner: &Owner, run: &Run) -> bool {
    matches!(owner, Owner::Object(_)) || run.marks.contains(RunMarks::COPIED)
}

/// How many page tables lead to `runs`, which are in order.
fn tables<'a>(runs: impl Iterator<Item = &'a Run>) -> u64 {
    let mut next = [0; LEVELS.len()];
    let mut count = 1;
    for run in runs {
        let last = run.page + u64::from(run.count).saturating_sub(1);
        for (next, bits) in next.iter_mut().zip(LEVELS) {
            let Range { start, end } = (run.page >> bits).max(*next)..(last >> bits) + 1;
            count += end.saturating_sub(start);
            *next = end.max(*next);
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parts::Runs;

    fn count(runs: &[(u64, u32)]) -> u64 {
        let runs = runs.iter().map(|&(page, count)| Run {
            page,
            frame: 0,
            count,
            marks: RunMarks::default(),
        });
        tables(runs.collect::<Vec<_>>().iter())
    }

    #[test]
    fn no_table_counts_twice() {
        assert_eq!(count(&[]), 1);
        assert_eq!(count(&[(0, 1)]), 4);
        assert_eq!(count(&[(0, 1), (5, 2), (511, 1)]), 4);
        assert_eq!(count(&[(0, 1), (512, 1)]), 5);
        assert_eq!(count(&[(511, 2)]), 5);
        assert_eq!(count(&[(0, 512 * 3)]), 6);
        assert_eq!(count(&[(0, 1), (1 << 18, 1), (1 << 27, 1)]), 1 + 3 + 3 + 2);
    }

    /// Nothing but `change`, which says what each costs.
    fn costs(change: impl FnOnce(&mut Costs)) -> Costs {
        let mut costs = Costs {
            once: 0,
            thread: 0,
            process: 0,
            mapping: 0,
            file: 0,
            descriptor: 0,
            group: 0,
            signal: 0,
            run: 0,
            shared_page: 0,
            table: 0,
        };
        change(&mut costs);
        costs
    }

    #[test]
    fn everything_counts() {
        let record = crate::tests::sample::x86();
        let count = |change: fn(&mut Costs)| record.bytes_to_go_on(&costs(change));
        let lens = |lens: &mut dyn Iterator<Item = usize>| lens.sum::<usize>() as u64;
        assert_eq!(count(|costs| costs.once = 7), 7);
        assert_eq!(count(|costs| costs.thread = 1), record.threads.len() as u64);
        assert_eq!(
            count(|costs| costs.process = 1),
            record.processes.len() as u64
        );
        assert_eq!(
            count(|costs| costs.mapping = 1),
            lens(&mut record.spaces.iter().map(|space| space.mappings.len()))
        );
        assert_eq!(count(|costs| costs.file = 1), record.files.len() as u64);
        assert_eq!(
            count(|costs| costs.group = 1),
            lens(&mut record.credentials.iter().map(|own| own.others.len()))
        );
        let pending = record.processes.iter().map(|process| process.pending.len());
        let mut pending = pending.chain(record.threads.iter().map(|one| one.pending.len()));
        assert_eq!(count(|costs| costs.signal = 1), lens(&mut pending));
        assert!(count(|costs| costs.table = 1) > record.spaces.len() as u64);
    }

    #[test]
    fn a_table_has_room_up_to_its_last_descriptor() {
        let mut record = crate::tests::sample::x86();
        let mut count = |number| {
            record.descriptors.truncate(1);
            let own = &mut record.descriptors[0].descriptors;
            own.truncate(1);
            own[0].number = number;
            record.bytes_to_go_on(&costs(|costs| costs.descriptor = 1))
        };
        assert_eq!([0, 2, 3, 1000].map(&mut count), [1, 4, 4, 1024]);
    }

    /// Those of files are in a list by their runs, and shared ones each.
    #[test]
    fn pages_count_by_who_has_them() {
        let mut record = crate::tests::sample::x86();
        let run = |count, marks| Run {
            page: 0,
            frame: 0,
            count,
            marks,
        };
        let own = record.objects[0].number;
        let count = |record: &Record| {
            let runs = record.bytes_to_go_on(&costs(|costs| costs.run = 1));
            let pages = record.bytes_to_go_on(&costs(|costs| costs.shared_page = 1));
            [runs, pages]
        };
        let with = |record: &mut Record, owner, contents| {
            record.objects[0].contents = contents;
            let mark = match owner {
                Owner::Space(_) => RunMarks::COPIED,
                Owner::Object(_) => RunMarks::default(),
            };
            record.runs = alloc::vec![Runs {
                owner,
                runs: alloc::vec![run(5, mark), run(300, RunMarks::default())],
            }];
        };
        with(&mut record, Owner::Object(own), Contents::Vdso(1));
        assert_eq!(count(&record), [2, 0]);
        with(&mut record, Owner::Object(own), Contents::Memory(true));
        assert_eq!(count(&record), [0, 305]);
        with(&mut record, Owner::Space(1), Contents::Memory(true));
        assert_eq!(count(&record), [1, 0]);
    }
}
