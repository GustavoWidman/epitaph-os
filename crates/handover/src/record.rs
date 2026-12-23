//! All objects of a record at once.

use alloc::vec::Vec;

use crate::{
    parts::{
        Aarch64Registers, Clock, Credentials, File, Machine, Object, Process, Runs, Space,
        Terminal, Thread, X86Registers,
    },
    section::{Found, Section, Sink, Sum, Writer},
    wire::Input,
    Error, Why,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub machine: Machine,
    pub clock: Clock,
    pub objects: Vec<Object>,
    pub spaces: Vec<Space>,
    pub runs: Vec<Runs>,
    pub terminals: Vec<Terminal>,
    pub files: Vec<File>,
    pub credentials: Vec<Credentials>,
    pub processes: Vec<Process>,
    pub threads: Vec<Thread>,
    /// One for each thread, of the one kind or the other.
    pub x86_registers: Vec<X86Registers>,
    pub aarch64_registers: Vec<Aarch64Registers>,
}

impl Record {
    pub fn write<S: Sink>(&self, sink: S) -> Result<(S, Sum), Error> {
        fn all<S: Sink, T: Section>(writer: &mut Writer<S>, sections: &[T]) -> Result<(), Error> {
            sections.iter().try_for_each(|section| writer.add(section))
        }
        let mut writer = Writer::new(sink);
        writer.add(&self.machine)?;
        writer.add(&self.clock)?;
        all(&mut writer, &self.objects)?;
        all(&mut writer, &self.spaces)?;
        all(&mut writer, &self.runs)?;
        all(&mut writer, &self.terminals)?;
        all(&mut writer, &self.files)?;
        all(&mut writer, &self.credentials)?;
        all(&mut writer, &self.processes)?;
        all(&mut writer, &self.threads)?;
        all(&mut writer, &self.x86_registers)?;
        all(&mut writer, &self.aarch64_registers)?;
        Ok(writer.finish())
    }

    /// Reads a record that has to be the one that `sum` is of.
    pub fn read(bytes: &[u8], sum: Sum) -> Result<Self, Error> {
        match Sum::of(bytes) == sum {
            true => Self::parse(bytes),
            false => Err(Why::Checksum.of("record")),
        }
    }

    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let mut input = Input::new(bytes);
        let mut last = 0;
        let mut parts = Parts::default();
        while !input.is_empty() {
            let found = Found::next(&mut input)?;
            if found.kind < last {
                return Err(Why::Value("sections out of order").of("record"));
            }
            last = found.kind;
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
    objects: Vec<Object>,
    spaces: Vec<Space>,
    runs: Vec<Runs>,
    terminals: Vec<Terminal>,
    files: Vec<File>,
    credentials: Vec<Credentials>,
    processes: Vec<Process>,
    threads: Vec<Thread>,
    x86_registers: Vec<X86Registers>,
    aarch64_registers: Vec<Aarch64Registers>,
}

impl Parts {
    pub(crate) fn take(&mut self, found: Found<'_>) -> Result<(), Error> {
        match found.kind {
            Machine::KIND => push(&mut self.machines, found),
            Clock::KIND => push(&mut self.clocks, found),
            Object::KIND => push(&mut self.objects, found),
            Space::KIND => push(&mut self.spaces, found),
            Runs::KIND => push(&mut self.runs, found),
            Terminal::KIND => push(&mut self.terminals, found),
            File::KIND => push(&mut self.files, found),
            Credentials::KIND => push(&mut self.credentials, found),
            Process::KIND => push(&mut self.processes, found),
            Thread::KIND => push(&mut self.threads, found),
            X86Registers::KIND => push(&mut self.x86_registers, found),
            Aarch64Registers::KIND => push(&mut self.aarch64_registers, found),
            _ => found.skip(),
        }
    }

    fn whole(self) -> Result<Record, Error> {
        Ok(Record {
            machine: only(self.machines)?,
            clock: only(self.clocks)?,
            objects: self.objects,
            spaces: self.spaces,
            runs: self.runs,
            terminals: self.terminals,
            files: self.files,
            credentials: self.credentials,
            processes: self.processes,
            threads: self.threads,
            x86_registers: self.x86_registers,
            aarch64_registers: self.aarch64_registers,
        })
    }
}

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
