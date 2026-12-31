//! `/proc/net/rpc`: a directory for each kind of question, over which
//! `rpc.mountd` answers and `exportfs` has the answers forgotten, and a file
//! with what clients have asked for.

use alloc::{boxed::Box, format, sync::Arc, vec::Vec};

use abi::Errno;
use vfs::Result;

use super::{
    channel::Files,
    counts::Shown,
    nodes::{Content, Directory, Entry, Leaf, Special},
};
use crate::namespace::Net;

/// Above the numbers of what is about processes.
const FIRST: u64 = 1 << 62;
/// Numbers that a directory and its files have.
const EACH: u64 = 4;

/// All that `net` has. Nothing here keeps the namespace.
pub fn directory(net: &Net, ino: u64) -> Directory {
    let nfsd = super::of(net);
    let all = nfsd.caches.all();
    Directory::new(ino, move || {
        let of_each = all.iter().zip(0_u64..).map(|(files, place)| {
            let ino = FIRST + EACH * place;
            Entry::new(files.name(), topic(files.clone(), ino))
        });
        let counts = Leaf::new(FIRST + EACH * all.len() as u64, 0o444, Shown(nfsd.clone()));
        Ok(of_each.chain([Entry::new("nfsd", counts)]).collect())
    })
}

fn topic(files: Arc<dyn Files>, ino: u64) -> Directory {
    Directory::new(ino, move || {
        let channel = files.clone();
        let open = Box::new(move || channel.clone().open());
        Ok(alloc::vec![
            Entry::new("channel", Special { ino: ino + 1, open }),
            Entry::new("content", Leaf::new(ino + 2, 0o400, Known(files.clone()))),
            Entry::new("flush", Leaf::new(ino + 3, 0o600, Flush(files.clone()))),
        ])
    })
}

struct Known(Arc<dyn Files>);

impl Content for Known {
    fn text(&self) -> Result<Vec<u8>> {
        self.0.content()
    }
}

/// Says up to when everything was forgotten. Whatever number is written has it
/// forgotten again.
struct Flush(Arc<dyn Files>);

impl Content for Flush {
    fn text(&self) -> Result<Vec<u8>> {
        Ok(format!("{}\n", self.0.flushed()).into_bytes())
    }

    fn take(&self, line: &[u8]) -> Result<()> {
        let is_number = !line.is_empty() && line.iter().all(u8::is_ascii_digit);
        is_number.then(|| self.0.forget()).ok_or(Errno::EINVAL)
    }
}
