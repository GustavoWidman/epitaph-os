//! What of the contents of files the servers do not have, and how it gets to
//! them.

use alloc::sync::Arc;

use abi::Errno;
use vfs::WriteErrors;

use super::{connection::Connection, node::Node, open::View};
use crate::{
    cgroup::memory::{Account, Choice},
    fs::{
        clock::Clocked,
        served::{Data, Served, Unsaved},
    },
};

type Result<T> = core::result::Result<T, Errno>;

impl Connection {
    /// Starts to write back whatever changed. Waits for no server.
    pub fn write_back(&self) {
        self.unsaved.each(|node| {
            node.start_write_back();
            node.send_times();
        });
    }

    /// Writes back whatever changed, and waits for the server. A file that it
    /// refuses keeps no other from getting there. The first error is the result.
    pub fn sync(&self) -> Result<()> {
        let is_dead = || self.with(|queue| queue.is_dead());
        self.unsaved.sync(|node| node.save(None), is_dead)
    }

    /// Has somebody who changes pages wait while the server owes too many.
    /// The caller holds nothing that the server could need.
    pub fn wait_for_room(&self) -> Result<()> {
        self.unsaved.wait_for_room(|| self.write_back())
    }
}

impl Node {
    pub fn data(&self) -> Result<&Arc<Data>> {
        self.check()?;
        match &self.data {
            Some(data) => Ok(data),
            None if self.is_dir() => Err(Errno::EISDIR),
            None => Err(Errno::EINVAL),
        }
    }

    /// Writes back the pages that changed and when that was, and waits for the
    /// server, which knows the open file as `handle`.
    pub fn save(self: &Arc<Self>, handle: Option<u64>) -> Result<()> {
        self.write_back()?;
        self.flush_times(handle)
    }
}

impl Served for Node {
    type Open = View;

    fn contents(&self) -> Option<&Arc<Data>> {
        self.data.as_ref()
    }

    fn unsaved(&self) -> &Unsaved<Node> {
        &self.connection.unsaved
    }

    fn lost_by_mount(&self) -> &WriteErrors {
        &self.connection.lost
    }

    fn write_limit(&self) -> Option<usize> {
        let session = self.connection.session_now()?;
        Some(session.write_limit())
    }
}

impl Clocked for Connection {
    fn drop_mapped(
        &self,
        choice: &Choice,
        want: usize,
        visits: &mut usize,
        any: bool,
    ) -> (usize, bool) {
        self.clock.drop_mapped(self, choice, want, visits, any)
    }
}

/// Unmaps up to about `want` pages of `choice` that servers have, and returns
/// how many.
pub fn unmap_of(choice: &Choice, want: usize) -> usize {
    let mut unmapped = 0;
    super::each_connection(|connection| {
        let mut last = 0;
        while unmapped < want {
            let Some((id, node)) = connection.next_node(last) else {
                break;
            };
            if node.has_pages_of(choice.account()) {
                unmapped += node.unmap_of(choice, want - unmapped);
            }
            last = id;
        }
    });
    unmapped
}

/// Starts to write back every file that has pages charged to `account` or
/// below it, or any. Waits for no server.
pub fn write_back_of(account: Option<&Account>) {
    super::each_connection(|connection| {
        connection.unsaved.each(|node| {
            if node.has_pages_of(account) {
                node.start_write_back();
            }
        });
    });
}
