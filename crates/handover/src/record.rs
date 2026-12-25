//! All objects of a record at once.

use alloc::vec::Vec;

use crate::{
    parts::{
        Aarch64Registers, Clock, Credentials, Descriptors, DiskFilesystem, EventFd, File, Handlers,
        Machine, MemoryAttributes, MemoryFilesystem, MemoryInodes, MemoryNames, Object, Owner,
        Pipe, Places, Process, Run, Runs, Setting, Space, Terminal, Thread, TimerFd, Waiting,
        X86Registers, READS,
    },
    section::{Found, Section, Sink, Source, Sum, Writer},
    Error, Why,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub machine: Machine,
    pub clock: Clock,
    /// In the order of their paths, each once.
    pub settings: Vec<Setting>,
    pub objects: Vec<Object>,
    pub spaces: Vec<Space>,
    pub runs: Vec<Runs>,
    pub terminals: Vec<Terminal>,
    pub pipes: Vec<Pipe>,
    pub eventfds: Vec<EventFd>,
    pub timerfds: Vec<TimerFd>,
    pub files: Vec<File>,
    pub credentials: Vec<Credentials>,
    pub handlers: Vec<Handlers>,
    pub places: Vec<Places>,
    pub descriptors: Vec<Descriptors>,
    pub processes: Vec<Process>,
    pub threads: Vec<Thread>,
    /// One for each thread, of the one kind or the other.
    pub x86_registers: Vec<X86Registers>,
    pub aarch64_registers: Vec<Aarch64Registers>,
    pub disk_filesystems: Vec<DiskFilesystem>,
    pub memory_filesystems: Vec<MemoryFilesystem>,
    pub memory_inodes: Vec<MemoryInodes>,
    pub memory_names: Vec<MemoryNames>,
    pub memory_attributes: Vec<MemoryAttributes>,
    /// By their holders, and then in order.
    pub waiting: Vec<Waiting>,
}

/// The place of the pages of `owner` among those of a record.
pub(crate) fn place_of(owner: &Owner) -> (u8, u32) {
    match *owner {
        Owner::Space(number) => (1, number),
        Owner::Object(number) => (2, number),
    }
}

impl Record {
    /// The pages of `owner`.
    pub fn runs_of(&self, owner: Owner) -> impl Iterator<Item = &[Run]> {
        let place = place_of(&owner);
        let first = self
            .runs
            .partition_point(|runs| place_of(&runs.owner) < place);
        let from_there = self.runs[first..].iter();
        let of_owner = from_there.take_while(move |runs| runs.owner == owner);
        of_owner.map(|runs| &runs.runs[..])
    }

    /// A record without programs and without files.
    pub fn of_machine(machine: Machine, clock: Clock) -> Self {
        Self {
            machine,
            clock,
            settings: Vec::new(),
            objects: Vec::new(),
            spaces: Vec::new(),
            runs: Vec::new(),
            terminals: Vec::new(),
            pipes: Vec::new(),
            eventfds: Vec::new(),
            timerfds: Vec::new(),
            files: Vec::new(),
            credentials: Vec::new(),
            handlers: Vec::new(),
            places: Vec::new(),
            descriptors: Vec::new(),
            processes: Vec::new(),
            threads: Vec::new(),
            x86_registers: Vec::new(),
            aarch64_registers: Vec::new(),
            disk_filesystems: Vec::new(),
            memory_filesystems: Vec::new(),
            memory_inodes: Vec::new(),
            memory_names: Vec::new(),
            memory_attributes: Vec::new(),
            waiting: Vec::new(),
        }
    }

    pub fn write<S: Sink>(&self, sink: S) -> Result<(S, Sum), Error> {
        fn all<S: Sink, T: Section>(writer: &mut Writer<S>, sections: &[T]) -> Result<(), Error> {
            sections.iter().try_for_each(|section| writer.add(section))
        }
        let mut writer = Writer::new(sink);
        writer.add(&self.machine)?;
        writer.add(&self.clock)?;
        all(&mut writer, &self.settings)?;
        all(&mut writer, &self.objects)?;
        all(&mut writer, &self.spaces)?;
        all(&mut writer, &self.runs)?;
        all(&mut writer, &self.terminals)?;
        all(&mut writer, &self.pipes)?;
        all(&mut writer, &self.eventfds)?;
        all(&mut writer, &self.timerfds)?;
        all(&mut writer, &self.files)?;
        all(&mut writer, &self.credentials)?;
        all(&mut writer, &self.handlers)?;
        all(&mut writer, &self.places)?;
        all(&mut writer, &self.descriptors)?;
        all(&mut writer, &self.processes)?;
        all(&mut writer, &self.threads)?;
        all(&mut writer, &self.x86_registers)?;
        all(&mut writer, &self.aarch64_registers)?;
        all(&mut writer, &self.disk_filesystems)?;
        all(&mut writer, &self.memory_filesystems)?;
        all(&mut writer, &self.memory_inodes)?;
        all(&mut writer, &self.memory_names)?;
        all(&mut writer, &self.memory_attributes)?;
        all(&mut writer, &self.waiting)?;
        Ok(writer.finish())
    }

    /// Reads a record that has to be the one that `sum` is of. It is in these
    /// `pieces`, which nobody has to join: that would take as much memory in one
    /// piece as the record is long.
    pub fn read<'a>(
        pieces: impl Iterator<Item = &'a [u8]> + Clone,
        sum: Sum,
    ) -> Result<Self, Error> {
        let mut found = Sum::default();
        pieces.clone().for_each(|piece| found.add(piece));
        match found == sum {
            true => Self::parse(pieces),
            false => Err(Why::Checksum.of("record")),
        }
    }

    pub(crate) fn parse<'a>(pieces: impl Iterator<Item = &'a [u8]>) -> Result<Self, Error> {
        let mut source = Source::new(pieces);
        let mut last = None;
        let mut parts = Parts::default();
        while !source.is_at_end() {
            let found = Found::next(&mut source)?;
            // One of an unknown kind may be anywhere.
            let place = READS.iter().position(|reads| reads.kind == found.kind);
            if place.is_some() {
                if place < last {
                    return Err(Why::Value("sections out of order").of("record"));
                }
                last = place;
            }
            parts.take(found)?;
        }
        parts.whole()
    }
}

/// The objects read so far.
#[derive(Default)]
pub(crate) struct Parts {
    machines: Vec<Machine>,
    clocks: Vec<Clock>,
    settings: Vec<Setting>,
    objects: Vec<Object>,
    spaces: Vec<Space>,
    runs: Vec<Runs>,
    terminals: Vec<Terminal>,
    pipes: Vec<Pipe>,
    eventfds: Vec<EventFd>,
    timerfds: Vec<TimerFd>,
    files: Vec<File>,
    credentials: Vec<Credentials>,
    handlers: Vec<Handlers>,
    places: Vec<Places>,
    descriptors: Vec<Descriptors>,
    processes: Vec<Process>,
    threads: Vec<Thread>,
    x86_registers: Vec<X86Registers>,
    aarch64_registers: Vec<Aarch64Registers>,
    disk_filesystems: Vec<DiskFilesystem>,
    memory_filesystems: Vec<MemoryFilesystem>,
    memory_inodes: Vec<MemoryInodes>,
    memory_names: Vec<MemoryNames>,
    memory_attributes: Vec<MemoryAttributes>,
    waiting: Vec<Waiting>,
}

impl Parts {
    pub(crate) fn take(&mut self, found: Found<'_>) -> Result<(), Error> {
        match found.kind {
            Machine::KIND => push(&mut self.machines, found),
            Clock::KIND => push(&mut self.clocks, found),
            Setting::KIND => push(&mut self.settings, found),
            Object::KIND => push(&mut self.objects, found),
            Space::KIND => push(&mut self.spaces, found),
            Runs::KIND => push(&mut self.runs, found),
            Terminal::KIND => push(&mut self.terminals, found),
            Pipe::KIND => push(&mut self.pipes, found),
            EventFd::KIND => push(&mut self.eventfds, found),
            TimerFd::KIND => push(&mut self.timerfds, found),
            File::KIND => push(&mut self.files, found),
            Credentials::KIND => push(&mut self.credentials, found),
            Handlers::KIND => push(&mut self.handlers, found),
            Places::KIND => push(&mut self.places, found),
            Descriptors::KIND => push(&mut self.descriptors, found),
            Process::KIND => push(&mut self.processes, found),
            Thread::KIND => push(&mut self.threads, found),
            X86Registers::KIND => push(&mut self.x86_registers, found),
            Aarch64Registers::KIND => push(&mut self.aarch64_registers, found),
            DiskFilesystem::KIND => push(&mut self.disk_filesystems, found),
            MemoryFilesystem::KIND => push(&mut self.memory_filesystems, found),
            MemoryInodes::KIND => push(&mut self.memory_inodes, found),
            MemoryNames::KIND => push(&mut self.memory_names, found),
            MemoryAttributes::KIND => push(&mut self.memory_attributes, found),
            Waiting::KIND => push(&mut self.waiting, found),
            _ => found.skip(),
        }
    }

    fn whole(self) -> Result<Record, Error> {
        Ok(Record {
            machine: only(self.machines)?,
            clock: only(self.clocks)?,
            settings: self.settings,
            objects: self.objects,
            spaces: self.spaces,
            runs: self.runs,
            terminals: self.terminals,
            pipes: self.pipes,
            eventfds: self.eventfds,
            timerfds: self.timerfds,
            files: self.files,
            credentials: self.credentials,
            handlers: self.handlers,
            places: self.places,
            descriptors: self.descriptors,
            processes: self.processes,
            threads: self.threads,
            x86_registers: self.x86_registers,
            aarch64_registers: self.aarch64_registers,
            disk_filesystems: self.disk_filesystems,
            memory_filesystems: self.memory_filesystems,
            memory_inodes: self.memory_inodes,
            memory_names: self.memory_names,
            memory_attributes: self.memory_attributes,
            waiting: self.waiting,
        })
    }
}

/// Never inlined, or whoever reads any kind has room on its stack for one of
/// each.
#[inline(never)]
fn push<T: Section>(sections: &mut Vec<T>, found: Found<'_>) -> Result<(), Error> {
    let section = found.read()?;
    sections
        .try_reserve(1)
        .map_err(|_| Why::NoMemory.of(T::NAME))?;
    sections.push(section);
    Ok(())
}

fn only<T: Section>(mut sections: Vec<T>) -> Result<T, Error> {
    match (sections.pop(), sections.is_empty()) {
        (Some(section), true) => Ok(section),
        _ => Err(Why::Value("not there once").of(T::NAME)),
    }
}
