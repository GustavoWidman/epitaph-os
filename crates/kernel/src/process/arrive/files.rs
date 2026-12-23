//! The descriptors of a process, the files behind them, and the terminals
//! behind those.

use alloc::{sync::Arc, vec::Vec};

use ::cred::Cred;
use abi::{OpenFlags, AT_FDCWD};
use handover::{parts, Record, Why};
use vfs::{Caller, Dev, FdTable, FsContext, OpenFile, Vfs};

use super::{wrong, Made};
use crate::{
    exec::HOST_PERSONALITY,
    kexec::memory::list_of,
    process::limits::RLIMIT_NOFILE,
    terminal::{console, Terminal, TerminalFile},
};

/// The terminals of a record, by their numbers.
pub struct Terminals(Vec<(u32, Arc<Terminal>)>);

impl Terminals {
    /// This kernel finds the lines out of the machine anew. The record has the
    /// device number of each.
    pub fn of(record: &Record) -> Made<Terminals> {
        let mut found = list_of(record.terminals.len()).map_err(|_| Why::NoMemory)?;
        for left in &record.terminals {
            let terminal = console::line(Dev::decode(left.device));
            let terminal = terminal.ok_or(wrong("a line that is not there"))?;
            found.push((left.number, terminal));
        }
        Ok(Terminals(found))
    }

    pub fn get(&self, number: u32) -> Option<&Arc<Terminal>> {
        let mut all = self.0.iter();
        all.find_map(|(own, terminal)| (*own == number).then_some(terminal))
    }

    /// Gives each the state that it had. Once the files on it are open, as one
    /// may keep others from that.
    pub fn go_on(&self, record: &Record) -> Made<()> {
        for ((_, terminal), left) in self.0.iter().zip(&record.terminals) {
            terminal.go_on_as(left).map_err(wrong)?;
        }
        Ok(())
    }
}

/// The descriptors of `process`, whose files have their names from `fs`.
pub fn table(
    record: &Record,
    process: &parts::Process,
    terminals: &Terminals,
    vfs: &Vfs,
    fs: &FsContext,
) -> Made<FdTable> {
    // The limit may be below a descriptor that was open before it.
    let files = FdTable::new(u32::MAX);
    let mut open: Vec<Arc<OpenFile>> = list_of(record.files.len()).map_err(|_| Why::NoMemory)?;
    // It had them open, whatever it may open as who it is.
    let caller = Caller {
        fs,
        files: &files,
        cred: &Arc::new(Cred::root()),
    };
    for left in &record.files {
        open.push(opened(left, terminals, vfs, &caller)?);
    }
    for descriptor in &process.descriptors {
        // Without `..`, as whoever adds a field has to see to it here.
        let parts::Descriptor {
            number,
            is_closed_by_exec,
            file,
        } = *descriptor;
        let place = record.files.iter().position(|left| left.number == file);
        let file = open[place.ok_or(wrong("no such file"))?].clone();
        let number = i32::try_from(number).map_err(|_| wrong("no such descriptor"))?;
        files
            .insert_at(number, file, is_closed_by_exec)
            .map_err(|_| wrong("no place for a descriptor"))?;
    }
    let [limit, _] = process.limits[RLIMIT_NOFILE];
    files.set_limit(u32::try_from(limit).unwrap_or(u32::MAX));
    Ok(files)
}

fn opened(
    left: &parts::File,
    terminals: &Terminals,
    vfs: &Vfs,
    caller: &Caller<'_>,
) -> Made<Arc<OpenFile>> {
    // Without `..`, as whoever adds a field has to see to it here.
    let parts::File {
        number: _,
        name,
        terminal,
        flags,
    } = left;
    let flags = OpenFlags::decode(HOST_PERSONALITY, *flags) | OpenFlags::O_NOCTTY;
    let file = vfs.open(caller, AT_FDCWD, &name.0, flags, 0);
    let file = file.map_err(|_| wrong("one that does not open"))?;
    let on_terminal = file.ops_as::<TerminalFile>();
    let own = on_terminal.as_deref().map(TerminalFile::terminal);
    match (own, terminals.get(*terminal)) {
        (Some(own), Some(wanted)) if Arc::ptr_eq(own, wanted) => Ok(file),
        _ => Err(wrong("one that is on another terminal")),
    }
}
