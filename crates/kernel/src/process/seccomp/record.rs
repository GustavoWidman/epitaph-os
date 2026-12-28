//! Filters on their way to another kernel, which checks and decodes them again.
//! Threads that have the same list of filters have one there, too: another
//! filter for all threads of a process needs that.

use alloc::{collections::BTreeMap, sync::Arc, vec::Vec};

use abi::{Errno, Personality};
use bpf::Instruction;
use handover::{
    parts::{CallFilter, CallLimit, CallLimits, CallsOf, INSTRUCTION_BYTES},
    Bytes, Record, Why,
};

use super::{Filter, Filters, Mode};
use crate::{
    kexec::memory::{list_of, push},
    process::{leave::shared::Shared, Thread},
    sched,
};

/// What holds back the threads that leave.
pub struct Leaving(Shared<Vec<Arc<Filter>>>);

impl Leaving {
    pub fn of<'a>(threads: impl Iterator<Item = &'a Thread>) -> Result<Self, Errno> {
        let limited = threads.filter(|thread| thread.seccomp_mode() != Mode::Disabled);
        Shared::of(limited.map(|thread| thread.seccomp.filters())).map(Self)
    }

    /// The number of the limits of `thread`, or 0.
    pub fn number_of(&self, thread: &Thread) -> Result<u32, Errno> {
        match thread.seccomp_mode() {
            Mode::Disabled => Ok(0),
            _ => self.0.number_of(&thread.seccomp.filters()),
        }
    }

    pub fn record(&self, record: &mut Record) -> Result<(), Errno> {
        let filters = self.0.all().flat_map(|(_, filters)| filters.iter());
        let filters = Shared::of(filters.cloned())?;
        for (number, filter) in filters.all() {
            push(&mut record.call_filters, filter.recorded(number)?)?;
            sched::reschedule_if_needed();
        }
        for (number, own) in self.0.all() {
            let mut limited_by = Vec::new();
            for filter in own.iter() {
                push(&mut limited_by, filters.number_of(filter)?)?;
            }
            // Filters are for a thread that has one.
            let limit = match limited_by.is_empty() {
                true => CallLimit::Strict,
                false => CallLimit::Filters(limited_by),
            };
            push(&mut record.limits, CallLimits { number, limit })?;
        }
        Ok(())
    }
}

/// What holds threads back again, by its number.
pub struct Arrived(BTreeMap<u32, (Mode, Filters)>);

impl Arrived {
    pub fn of(record: &Record) -> Result<Self, Why> {
        let mut filters = BTreeMap::new();
        for left in &record.call_filters {
            filters.insert(left.number, Arc::new(Filter::arrived(left)?));
            sched::reschedule_if_needed();
        }
        let find = |number| {
            let filter: Option<&Arc<Filter>> = filters.get(number);
            filter.cloned().ok_or(Why::Value("no such filter"))
        };
        // One by one, as `collect` sorts in 4 KiB on the stack.
        let mut limits = BTreeMap::new();
        for left in &record.limits {
            let limit = match &left.limit {
                CallLimit::Strict => (Mode::Strict, Filters::default()),
                CallLimit::Filters(numbers) => {
                    let filters = numbers.iter().map(find).collect::<Result<Vec<_>, _>>()?;
                    (Mode::Filter, Arc::new(filters))
                }
            };
            limits.insert(left.number, limit);
        }
        Ok(Self(limits))
    }

    /// Holds `thread`, which has not run yet, back as `number` says.
    pub fn limit(&self, thread: &Thread, number: u32) -> Result<(), Why> {
        if number == 0 {
            return Ok(());
        }
        let (mode, filters) = self.0.get(&number).ok_or(Why::Value("no such limits"))?;
        thread.limit(*mode, filters.clone());
        Ok(())
    }
}

/// Whether this kernel takes the filter `left`.
pub fn check(left: &CallFilter) -> Result<(), Why> {
    Filter::arrived(left).map(drop)
}

impl Filter {
    fn recorded(&self, number: u32) -> Result<CallFilter, Errno> {
        // Without `..`, as whoever adds a field has to see to it here.
        let Filter {
            program: _,
            listing,
            logs,
            // The survey found nobody behind it, so that a call that is left to
            // a supervisor fails as if there were none.
            notifier: _,
            personality,
        } = self;
        let mut program = Vec::new();
        let len = listing.len() * INSTRUCTION_BYTES;
        program.try_reserve_exact(len).map_err(|_| Errno::ENOMEM)?;
        for instruction in listing {
            program.extend_from_slice(&instruction.encode());
        }
        Ok(CallFilter {
            number,
            knows: match personality {
                Personality::LinuxX86_64 => CallsOf::X86_64,
                Personality::LinuxAarch64 => CallsOf::Aarch64,
            },
            logs: *logs,
            program: Bytes(program),
        })
    }

    fn arrived(left: &CallFilter) -> Result<Self, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let CallFilter {
            number: _,
            knows,
            logs,
            program,
        } = left;
        let personality = match knows {
            CallsOf::X86_64 => Personality::LinuxX86_64,
            CallsOf::Aarch64 => Personality::LinuxAarch64,
        };
        let instructions = program.0.as_chunks().0.iter().copied();
        let mut listing = list_of(instructions.len()).map_err(|_| Why::NoMemory)?;
        listing.extend(instructions.map(Instruction::decode));
        Filter::new(listing, *logs, None, personality).map_err(|why| match why {
            Errno::ENOMEM => Why::NoMemory,
            _ => Why::Value("no filter"),
        })
    }
}
