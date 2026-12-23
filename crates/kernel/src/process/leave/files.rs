//! The descriptors of a process, the files behind them, and the terminals
//! behind those.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{Descriptor, File},
    Bytes, Record,
};
use vfs::{OpenFile, Path};

use crate::{
    kexec::{
        memory::{list_of, push},
        programs::refused,
    },
    process::{survey, Thread},
    terminal::{job, Terminal, TerminalFile},
};

/// The terminals in `record`. The number of each is its place, from 1.
struct Terminals<'a> {
    found: Vec<Arc<Terminal>>,
    record: &'a mut Record,
}

impl Terminals<'_> {
    fn number_of(&mut self, terminal: &Arc<Terminal>) -> Result<u32, Errno> {
        let is_it = |found: &Arc<Terminal>| Arc::ptr_eq(found, terminal);
        if let Some(place) = self.found.iter().position(is_it) {
            return Ok(place as u32 + 1);
        }
        let number = self.found.len() as u32 + 1;
        let recorded = terminal.recorded(number);
        let recorded = recorded.ok_or_else(|| refused(&"a terminal that is no serial line"))??;
        push(&mut self.record.terminals, recorded)?;
        push(&mut self.found, terminal.clone())?;
        Ok(number)
    }
}

/// The number that the terminal which controls `thread`'s process has in the
/// record, or 0, and the descriptors.
pub struct Descriptors {
    pub terminal: u32,
    pub all: Vec<Descriptor>,
}

/// Adds the terminals and files of `thread` to `record`. The names of files
/// are as seen from `top`.
pub fn add(thread: &Thread, top: &Path, record: &mut Record) -> Result<Descriptors, Errno> {
    let mut terminals = Terminals {
        found: Vec::new(),
        record,
    };
    let terminal = match job::of(thread.process()) {
        Some(terminal) => terminals.number_of(&terminal)?,
        None => 0,
    };
    let table = thread.live_files().ok_or(Errno::ESRCH)?;
    let mut open = Vec::new();
    for one in survey::open_files(&table) {
        push(&mut open, one)?;
    }
    let mut all = list_of(open.len())?;
    for (number, _) in &open {
        all.push(Descriptor {
            number: *number as u32,
            is_closed_by_exec: table.cloexec(*number)?,
            file: 0,
        });
    }
    // Several descriptors may name one file, which has one number.
    let address = |place: usize| Arc::as_ptr(&open[place].1).addr();
    let mut places = list_of(open.len())?;
    places.extend(0..open.len());
    places.sort_unstable_by_key(|&place| address(place));
    for (index, same) in places
        .chunk_by(|&one, &next| address(one) == address(next))
        .enumerate()
    {
        let number = index as u32 + 1;
        let file = recorded(&open[same[0]].1, number, thread, top, &mut terminals)?;
        push(&mut terminals.record.files, file)?;
        for &place in same {
            all[place].file = number;
        }
    }
    Ok(Descriptors { terminal, all })
}

fn recorded(
    file: &OpenFile,
    number: u32,
    thread: &Thread,
    top: &Path,
    terminals: &mut Terminals<'_>,
) -> Result<File, Errno> {
    let on_terminal = file.ops_as::<TerminalFile>();
    let on_terminal = on_terminal.ok_or_else(|| refused(&"a file that is no terminal"))?;
    let path = file.path();
    let path = path.ok_or_else(|| refused(&"a terminal without a name"))?;
    Ok(File {
        number,
        name: Bytes(path.name_from(top)),
        terminal: terminals.number_of(on_terminal.terminal())?,
        flags: file.flags().encode(thread.process().personality()),
    })
}
