//! Files of a server on their way to the next kernel, which asks for their
//! attributes before somebody uses them, and for their names.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use ::fuse::answer::{Attributes, Entry, Time};
use abi::Errno;
use handover::{
    parts::{FileTime, FuseAttributes, FuseFile},
    Why,
};

use super::{Connection, Node};

impl Node {
    /// The number that the record has it by.
    pub fn place(&self) -> u64 {
        self.place
    }

    /// Whether it is in the list that somebody makes of files.
    pub fn is_in_list(&self) -> bool {
        self.is_in_list.load(Ordering::Relaxed)
    }

    pub fn set_in_list(&self, is_in_list: bool) {
        self.is_in_list.store(is_in_list, Ordering::Relaxed);
    }

    pub fn recorded(&self) -> FuseFile {
        let (attributes, owes_times, lookups) = {
            let state = self.state.lock();
            (attributes_of(&state.attr), state.owes_times, state.lookups)
        };
        let data = self.data.as_ref();
        let lost = data.and_then(|data| *data.lost_at_close.lock());
        FuseFile {
            number: self.place,
            id: self.id,
            generation: self.generation,
            lookups,
            attributes,
            owes_times,
            is_stale: self.is_bad(),
            is_removed: self.names.is_removed(),
            lost: lost.map_or(0, |error| error as u32),
        }
    }

    /// The file that the last kernel `left`, which `connection` finds again if
    /// it still serves something.
    pub fn arrived(connection: &Arc<Connection>, left: &FuseFile) -> Result<Arc<Node>, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let FuseFile {
            number,
            id,
            generation,
            lookups,
            attributes,
            owes_times,
            is_stale,
            is_removed,
            lost,
        } = left;
        let entry = Entry {
            node: *id,
            generation: *generation,
            entry_valid: 0,
            attr_valid: 0,
            attr: attributes_from(attributes),
        };
        let node = Node::with(connection, *number, &entry);
        {
            let mut state = node.state.lock();
            state.owes_times = *owes_times;
            state.lookups = *lookups;
        }
        if *is_removed {
            node.names.was_removed();
        }
        if *lost != 0 {
            let error = u16::try_from(*lost).ok().and_then(Errno::from_raw);
            let error = error.ok_or(Why::Value("no such error"))?;
            let data = node.data.as_ref();
            let data = data.ok_or(Why::Value("a loss of a file without data"))?;
            *data.lost_at_close.lock() = Some(error);
        }
        node.is_bad.store(*is_stale, Ordering::Release);
        Ok(node)
    }
}

fn time_of(time: Time) -> FileTime {
    FileTime {
        seconds: time.sec,
        nanos: time.nsec,
    }
}

fn time_from(time: &FileTime) -> Time {
    Time {
        sec: time.seconds,
        nsec: time.nanos,
    }
}

fn attributes_of(attr: &Attributes) -> FuseAttributes {
    // Without `..`, as whoever adds a field has to see to it here.
    let Attributes {
        ino,
        mode,
        nlink,
        uid,
        gid,
        size,
        blocks,
        atime,
        mtime,
        ctime,
        major,
        minor,
        block_size,
    } = *attr;
    FuseAttributes {
        number: ino,
        mode,
        links: nlink,
        user: uid,
        group: gid,
        size,
        blocks,
        accessed: time_of(atime),
        modified: time_of(mtime),
        changed: time_of(ctime),
        node: [major, minor],
        block_size,
    }
}

fn attributes_from(left: &FuseAttributes) -> Attributes {
    // Without `..`, as whoever adds a field has to see to it here.
    let FuseAttributes {
        number,
        mode,
        links,
        user,
        group,
        size,
        blocks,
        accessed,
        modified,
        changed,
        node: [major, minor],
        block_size,
    } = left;
    Attributes {
        ino: *number,
        mode: *mode,
        nlink: *links,
        uid: *user,
        gid: *group,
        size: *size,
        blocks: *blocks,
        atime: time_from(accessed),
        mtime: time_from(modified),
        ctime: time_from(changed),
        major: *major,
        minor: *minor,
        block_size: *block_size,
    }
}
