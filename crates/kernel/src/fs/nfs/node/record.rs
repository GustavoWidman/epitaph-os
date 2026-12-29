//! The files of a server on their way to the next kernel: what it calls each,
//! and what it said of them last. Their contents stay behind, as the server has
//! all of that.

use alloc::{sync::Arc, vec::Vec};

use abi::Errno;
use handover::{
    parts::{FileTime, NfsAttributes, NfsFile, NfsHidden},
    Bytes, Why,
};
use nfs::{
    attr::{Attributes, Bitmap, Fsid, Kind, Owner, Time},
    handle::{self, Handle},
};
use vfs::Dev;

use super::{Export, Hidden, Node};
use crate::kexec::memory::{bytes_of, list_of};

// The record would be refused with a longer one.
const _: () = assert!(handle::MOST <= NfsFile::HANDLE);

impl Node {
    /// The number that the record has it by.
    pub fn place(&self) -> u64 {
        self.number
    }

    /// The directory with the name that it has at the server while it is only
    /// open.
    pub fn hidden_in(&self) -> Option<Arc<Node>> {
        self.hidden.lock().as_ref().map(|hidden| hidden.dir.clone())
    }

    pub fn recorded(&self) -> Result<NfsFile, Errno> {
        // To the next kernel this counts as told.
        self.log_loss();
        // Nobody hides a file while programs stand still.
        let hidden = {
            let len = self.hidden.lock().as_ref().map(|hidden| hidden.name.len());
            let mut name: Vec<u8> = list_of(len.unwrap_or(0))?;
            self.hidden.lock().as_ref().map(|hidden| {
                name.extend_from_slice(&hidden.name);
                (hidden.dir.number, name)
            })
        };
        let hidden = hidden.map(|(directory, name)| NfsHidden {
            directory,
            name: Bytes(name),
        });
        let (attributes, listing) = {
            let state = self.state.lock();
            (state.attributes, state.listing)
        };
        Ok(NfsFile {
            number: self.number,
            handle: bytes_of(self.handle.as_slice())?,
            device: self.dev.encode(),
            attributes: attributes_of(&attributes),
            listing,
            hidden,
        })
    }

    /// The file of `export` that the last kernel `left`, without its hidden
    /// name. The server is asked for its attributes before somebody uses them.
    pub fn arrived(export: &Arc<Export>, left: &NfsFile) -> Result<Arc<Node>, Why> {
        // Without `..`, as whoever adds a field has to see to it here.
        let NfsFile {
            number,
            handle,
            device,
            attributes,
            listing,
            hidden: _,
        } = left;
        let handle = Handle::new(&handle.0).ok_or(Why::Value("a handle that is too long"))?;
        let attributes = attributes_from(attributes)?;
        let node = Node::with(export, *number, &handle, &attributes, Dev::decode(*device));
        node.state.lock().listing = *listing;
        if let Some(data) = &node.data {
            data.may_have_losses();
        }
        Ok(node)
    }

    /// Gives it the hidden name that it `left`, in the directory `dir`.
    pub fn go_on_hidden(&self, left: &NfsHidden, dir: Arc<Node>) {
        let name = left.name.0.clone().into_boxed_slice();
        *self.hidden.lock() = Some(Hidden { dir, name });
    }
}

fn time_of(time: Time) -> FileTime {
    FileTime {
        seconds: time.seconds,
        nanos: time.nanoseconds,
    }
}

fn time_from(left: &FileTime) -> Time {
    Time {
        seconds: left.seconds,
        nanoseconds: left.nanos,
    }
}

fn number_of(owner: Owner) -> Option<u32> {
    match owner {
        Owner::Number(number) => Some(number),
        Owner::Named => None,
    }
}

fn attributes_of(attributes: &Attributes) -> NfsAttributes {
    // Without `..`, as whoever adds a field has to see to it here.
    let Attributes {
        has,
        kind,
        change,
        size,
        fsid,
        // Of an entry in a listing alone.
        error: _,
        // The file has it.
        handle: _,
        fileid,
        mode,
        links,
        owner,
        group,
        device,
        space_used,
        accessed,
        created,
        changed,
        modified,
        mounted_on,
    } = *attributes;
    NfsAttributes {
        has: has.words(),
        kind: kind as u32,
        change,
        size,
        space_used,
        filesystem: [fsid.major, fsid.minor],
        number: fileid,
        mounted_on,
        mode,
        links,
        user: number_of(owner),
        group: number_of(group),
        node: [device.0, device.1],
        born: time_of(created),
        accessed: time_of(accessed),
        modified: time_of(modified),
        changed: time_of(changed),
    }
}

fn attributes_from(left: &NfsAttributes) -> Result<Attributes, Why> {
    // Without `..`, as whoever adds a field has to see to it here.
    let NfsAttributes {
        has,
        kind,
        change,
        size,
        space_used,
        filesystem: [major, minor],
        number,
        mounted_on,
        mode,
        links,
        user,
        group,
        node,
        born,
        accessed,
        modified,
        changed,
    } = left;
    let owner = |number: &Option<u32>| number.map_or(Owner::Named, Owner::Number);
    Ok(Attributes {
        has: Bitmap::of_words(*has),
        kind: Kind::with_number(*kind).ok_or(Why::Value("no such kind of file"))?,
        change: *change,
        size: *size,
        fsid: Fsid {
            major: *major,
            minor: *minor,
        },
        error: 0,
        handle: Handle::NONE,
        fileid: *number,
        mode: *mode,
        links: *links,
        owner: owner(user),
        group: owner(group),
        device: (node[0], node[1]),
        space_used: *space_used,
        accessed: time_from(accessed),
        created: time_from(born),
        changed: time_from(changed),
        modified: time_from(modified),
        mounted_on: *mounted_on,
    })
}
