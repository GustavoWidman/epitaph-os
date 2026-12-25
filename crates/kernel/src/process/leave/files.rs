//! The tables of descriptors, the files behind them, and the terminals behind
//! those.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{self, Descriptor},
    Bytes, Record,
};
use vfs::{FdTable, OpenFile, Path};

use super::shared::Shared;
use crate::{
    exec::HOST_PERSONALITY,
    kexec::{memory::push, programs::refused},
    process::{survey, Process},
    terminal::{job, Terminal, TerminalFile},
};

/// Adds all `tables` to `record`, with the files in them and the terminals of
/// those and of the `processes`, which it returns. The names of files are as
/// seen from `top`.
pub fn add(
    tables: &Shared<FdTable>,
    processes: &[Arc<Process>],
    top: &Path,
    record: &mut Record,
) -> Result<Shared<Terminal>, Errno> {
    let all = tables.all();
    let files = all.flat_map(|(_, table)| survey::open_files(table));
    let files = Shared::of(files.map(|(_, file)| file))?;
    let terminals = {
        let of_files = files.all().filter_map(|(_, file)| {
            let on_terminal = file.ops_as::<TerminalFile>()?;
            Some(on_terminal.terminal().clone())
        });
        let of_processes = processes.iter().filter_map(|process| job::of(process));
        Shared::of(of_files.chain(of_processes))?
    };
    for (number, terminal) in terminals.all() {
        let recorded = terminal.recorded(number);
        let recorded = recorded.ok_or_else(|| refused(&"a terminal that is no serial line"))??;
        push(&mut record.terminals, recorded)?;
    }
    for (number, file) in files.all() {
        push(&mut record.files, recorded(file, number, top, &terminals)?)?;
    }
    for (number, table) in tables.all() {
        let mut descriptors = Vec::new();
        for (descriptor, file) in survey::open_files(table) {
            let descriptor = Descriptor {
                number: descriptor as u32,
                is_closed_by_exec: table.cloexec(descriptor)?,
                file: files.number_of(&file)?,
            };
            push(&mut descriptors, descriptor)?;
        }
        let table = parts::Descriptors {
            number,
            descriptors,
        };
        push(&mut record.descriptors, table)?;
    }
    Ok(terminals)
}

fn recorded(
    file: &OpenFile,
    number: u32,
    top: &Path,
    terminals: &Shared<Terminal>,
) -> Result<parts::File, Errno> {
    let on_terminal = file.ops_as::<TerminalFile>();
    let on_terminal = on_terminal.ok_or_else(|| refused(&"a file that is no terminal"))?;
    let path = file.path();
    let path = path.ok_or_else(|| refused(&"a terminal without a name"))?;
    Ok(parts::File {
        number,
        name: Bytes(path.name_from(top)),
        terminal: terminals.number_of(on_terminal.terminal())?,
        flags: file.flags().encode(HOST_PERSONALITY),
    })
}
