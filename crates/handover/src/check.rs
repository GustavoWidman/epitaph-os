//! Whether the objects of a record fit together. A kernel that builds from
//! one which passes finds every object that another names, and no page or
//! frame twice.

use crate::{
    parts::{Clock, Mapping, Owner, Process, Run, RunMarks, Runs, Space, Thread},
    section::Section,
    Error, Record, Why, PAGE_SIZE,
};

const PAGE: u64 = PAGE_SIZE as u64;
/// The highest number of a signal.
const SIGNALS: u32 = 64;

/// What the reading kernel knows of the machine.
pub struct Surroundings<'a> {
    /// The end of the addresses that a program may use.
    pub user_end: u64,
    /// Takes the frame with this number for the record. Says no if the old
    /// kernel did not leave it to that, or if it was taken before.
    pub take: &'a mut dyn FnMut(u64) -> bool,
}

type Checked = Result<(), &'static str>;

impl Record {
    pub fn check(&self, around: Surroundings<'_>) -> Result<(), Error> {
        self.check_numbers()?;
        self.check_clock()?;
        each(&self.spaces, |space| {
            self.check_space(space, around.user_end)
        })?;
        self.check_order_of_runs()?;
        each(&self.runs, |runs| self.check_runs(runs))?;
        each(&self.files, |file| {
            exists(&self.terminals, |at| at.number, file.terminal, NO_TERMINAL)
        })?;
        if self.processes.first().is_none_or(|first| first.pid != 1) {
            return Err(Why::Value("no first process").of("record"));
        }
        each(&self.processes, |process| self.check_process(process))?;
        each(&self.threads, |thread| self.check_thread(thread))?;
        self.check_registers()?;
        self.check_frames(around.take)
    }

    fn check_numbers(&self) -> Result<(), Error> {
        rising(&self.objects, |object| object.number)?;
        rising(&self.spaces, |space| space.number)?;
        rising(&self.terminals, |terminal| terminal.number)?;
        rising(&self.files, |file| file.number)?;
        rising(&self.credentials, |credentials| credentials.number)?;
        rising(&self.processes, |process| process.pid)?;
        rising(&self.threads, |thread| thread.tid)
    }

    fn check_clock(&self) -> Result<(), Error> {
        let rates = [self.clock.nanos_per_tick, self.clock.boot_nanos_per_tick];
        match rates.contains(&0) {
            true => Err(Why::Value("a clock that stands still").of(Clock::NAME)),
            false => Ok(()),
        }
    }

    fn check_space(&self, space: &Space, user_end: u64) -> Checked {
        let heap = [space.heap_start, space.heap_end];
        for [start, end] in [heap, space.arguments, space.environment] {
            if start > end || end > user_end {
                return Err("a range that is no range");
            }
        }
        let mut free = 0;
        for mapping in &space.mappings {
            let Mapping { start, end, .. } = *mapping;
            if !start.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE) {
                return Err("a mapping of a part of a page");
            }
            if start < free || start >= end || end > user_end {
                return Err("a mapping out of place");
            }
            free = end;
            if mapping.object != 0 {
                exists(&self.objects, |at| at.number, mapping.object, NO_OBJECT)?;
                let pages = (end - start) / PAGE;
                let last = mapping.first_page.checked_add(pages);
                last.ok_or("a mapping past the end of all pages")?;
            }
        }
        Ok(())
    }

    /// All pages of one owner follow each other, whichever of its [`Runs`]
    /// they are in.
    fn check_order_of_runs(&self) -> Result<(), Error> {
        let mut last = ((0, 0), 0);
        for runs in &self.runs {
            let owner = match runs.owner {
                Owner::Space(number) => (1, number),
                Owner::Object(number) => (2, number),
            };
            if owner < last.0 {
                return Err(Why::Value("owners out of order").of(Runs::NAME));
            }
            if owner > last.0 {
                last = (owner, 0);
            }
            for run in &runs.runs {
                if run.count == 0 || run.page < last.1 {
                    return Err(Why::Value("pages out of order").of(Runs::NAME));
                }
                last.1 = end_of(run.page, run).map_err(|why| Why::Value(why).of(Runs::NAME))?;
            }
        }
        Ok(())
    }

    fn check_runs(&self, runs: &Runs) -> Checked {
        match runs.owner {
            Owner::Space(number) => {
                let space = find(&self.spaces, |at| at.number, number).ok_or(NO_SPACE)?;
                runs.runs.iter().try_for_each(|run| is_mapped(space, run))
            }
            Owner::Object(number) => {
                let object = find(&self.objects, |at| at.number, number).ok_or(NO_OBJECT)?;
                let pages = object.len.div_ceil(PAGE);
                runs.runs.iter().try_for_each(|run| {
                    if run.marks != RunMarks::default() {
                        return Err("a guard in an object");
                    }
                    match end_of(run.page, run)? <= pages {
                        true => Ok(()),
                        false => Err("a page past the end of its object"),
                    }
                })
            }
        }
    }

    /// Each frame is there once, and is one that the old kernel kept.
    fn check_frames(&self, take: &mut dyn FnMut(u64) -> bool) -> Result<(), Error> {
        let wrong = |why| Why::Value(why).of(Runs::NAME);
        for run in self.runs.iter().flat_map(|runs| &runs.runs) {
            if run.marks.contains(RunMarks::GUARD) {
                if run.frame != 0 {
                    return Err(wrong("a guard with a frame"));
                }
                continue;
            }
            let end = end_of(run.frame, run).map_err(wrong)?;
            if !(run.frame..end).all(&mut *take) {
                return Err(wrong("a frame that was not kept, or is there twice"));
            }
        }
        Ok(())
    }

    fn check_process(&self, process: &Process) -> Checked {
        exists(&self.spaces, |at| at.number, process.space, NO_SPACE)?;
        if process.terminal != 0 {
            let number = process.terminal;
            exists(&self.terminals, |at| at.number, number, NO_TERMINAL)?;
        }
        if process.tracer > 0 {
            exists(&self.processes, |at| at.pid, process.tracer, NO_PROCESS)?;
        }
        self.check_parents(process)?;
        if !self.threads.iter().any(|at| at.process == process.pid) {
            return Err("a process without a thread");
        }
        let signals = process.handlers.iter().map(|handler| handler.signal);
        if !signals
            .clone()
            .all(|signal| (1..=SIGNALS).contains(&signal))
        {
            return Err("a handler of no signal");
        }
        if !signals.is_sorted_by(|one, next| one < next) {
            return Err("handlers out of order");
        }
        let descriptors = &process.descriptors;
        if !descriptors.is_sorted_by(|one, next| one.number < next.number) {
            return Err("descriptors out of order");
        }
        descriptors
            .iter()
            .try_for_each(|at| exists(&self.files, |file| file.number, at.file, "no such file"))
    }

    /// The way up from `process` ends.
    fn check_parents(&self, process: &Process) -> Checked {
        let mut parent = process.parent;
        for _ in &self.processes {
            if parent == 0 {
                return Ok(());
            }
            let above = find(&self.processes, |at| at.pid, parent);
            parent = above.ok_or(NO_PROCESS)?.parent;
        }
        match parent {
            0 => Ok(()),
            _ => Err("a process above itself"),
        }
    }

    fn check_thread(&self, thread: &Thread) -> Checked {
        exists(&self.processes, |at| at.pid, thread.process, NO_PROCESS)?;
        let is_first = thread.tid == thread.process;
        if !is_first && find(&self.processes, |at| at.pid, thread.tid).is_some() {
            return Err("the number of another process");
        }
        let number = thread.credentials;
        exists(
            &self.credentials,
            |at| at.number,
            number,
            "no such credentials",
        )
    }

    /// Every thread has registers, all of them those of one CPU's.
    fn check_registers(&self) -> Result<(), Error> {
        let threads = || self.threads.iter().map(|thread| thread.tid);
        let fits = match &self.x86_registers[..] {
            [] => threads().eq(self.aarch64_registers.iter().map(|at| at.thread)),
            registers => {
                self.aarch64_registers.is_empty()
                    && threads().eq(registers.iter().map(|at| at.thread))
            }
        };
        match fits {
            true => Ok(()),
            false => Err(Why::Value("not the registers of its threads").of("record")),
        }
    }
}

const NO_OBJECT: &str = "no such object";
const NO_SPACE: &str = "no such address space";
const NO_TERMINAL: &str = "no such terminal";
const NO_PROCESS: &str = "no such process";

/// Looks at all of `sections` and names the first that is wrong.
fn each<T: Section>(sections: &[T], check: impl FnMut(&T) -> Checked) -> Result<(), Error> {
    sections
        .iter()
        .try_for_each(check)
        .map_err(|why| Why::Value(why).of(T::NAME))
}

/// Whether the numbers are above 0 and rise, so that each is there once.
fn rising<T: Section, N: Ord + Default>(
    sections: &[T],
    number: impl Fn(&T) -> N,
) -> Result<(), Error> {
    let first = sections.first().map(&number);
    let rise = sections.is_sorted_by(|one, next| number(one) < number(next));
    match rise && first.is_none_or(|first| first > N::default()) {
        true => Ok(()),
        false => Err(Why::Value("numbers out of order").of(T::NAME)),
    }
}

fn find<T, N: Ord>(sections: &[T], number: impl Fn(&T) -> N, wanted: N) -> Option<&T> {
    let at = sections.binary_search_by_key(&wanted, number).ok()?;
    sections.get(at)
}

fn exists<T, N: Ord>(
    sections: &[T],
    number: impl Fn(&T) -> N,
    wanted: N,
    why: &'static str,
) -> Checked {
    find(sections, number, wanted).map(|_| ()).ok_or(why)
}

/// The number after the last of the run that begins with `first`.
fn end_of(first: u64, run: &Run) -> Result<u64, &'static str> {
    first
        .checked_add(run.count.into())
        .ok_or("a run past the end of all pages")
}

/// Whether one mapping has all pages of `run`.
fn is_mapped(space: &Space, run: &Run) -> Checked {
    let end = end_of(run.page, run)?;
    let mappings = &space.mappings;
    let after = mappings.partition_point(|mapping| mapping.start / PAGE <= run.page);
    match after.checked_sub(1).map(|at| &mappings[at]) {
        Some(mapping) if end <= mapping.end / PAGE => Ok(()),
        _ => Err("a page outside the mappings"),
    }
}
