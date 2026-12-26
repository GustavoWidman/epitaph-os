//! What a server tells the kernel without having been asked: what it
//! remembers of files is old, bytes for its pages, or that events came.
//!
//! The thread of the server that tells it may be the only one that answers
//! requests, so nothing here waits for an answer, but for a page that is just
//! being read.

use alloc::{collections::BTreeSet, sync::Arc, vec::Vec};

use ::fuse::{
    notify::{self, Notice},
    proto::Retrieve,
    request::Request,
};
use abi::Errno;
use buffer::{Buffer, Bytes};
use vfs::{Gather, Page, NAME_MAX, PAGE_SIZE};

use super::{
    connection::{Body, Connection},
    node::Node,
};
use crate::{
    block::pages::Lookup,
    cgroup::memory,
    fs::served::{wait_for, Served, PAGE},
    mm::{asked, contents},
};

type Result<T> = core::result::Result<T, Errno>;

/// How many numbers of nodes are read at a time.
const BATCH: usize = 512;

/// The next `len` bytes that the server writes, in memory of [`asked`].
pub fn gathered(len: usize, gather: Gather<'_>) -> Result<Bytes> {
    if len == 0 {
        return Ok(Bytes::default());
    }
    let buffer = asked::has_room(len).then(|| Buffer::try_new(len));
    let mut buffer = buffer.flatten().ok_or(Errno::ENOMEM)?;
    match gather(&mut buffer, len) == len {
        true => Ok(buffer.freeze()),
        false => Err(Errno::EFAULT),
    }
}

/// Takes the notification `code`, whose `len` bytes `gather` brings.
pub fn take(connection: &Arc<Connection>, code: i32, len: usize, gather: Gather<'_>) -> Result<()> {
    let notice = notify::read(code, len, NAME_MAX, |to| {
        to.copy_from_slice(&gathered(to.len(), gather)?);
        Ok(())
    })?;
    let known = |id| connection.known_node(id).ok_or(Errno::ENOENT);
    match notice {
        Notice::Poll(number) => connection.watches.call(number),
        Notice::Inode { node, offset, len } => {
            let node = known(node)?;
            node.expire();
            if offset >= 0 {
                let (start, len) = (offset as u64, u64::try_from(len).unwrap_or(0));
                let end = match len {
                    0 => u64::MAX,
                    len => (start + len).div_ceil(PAGE),
                };
                node.drop_pages(start / PAGE..end);
            }
        }
        Notice::Entry { dir, name, expires } => known(dir)?.name_is_stale(&name, expires)?,
        Notice::Deleted { dir, node, name } => known(dir)?.name_was_removed(&name, node)?,
        Notice::Store { node, offset, size } => {
            store(&known(node)?, offset, size as usize, gather)?;
        }
        Notice::Retrieve(wanted) => retrieve(connection, &known(wanted.nodeid)?, &wanted)?,
        Notice::Resend => connection.resend(),
        Notice::Epoch => connection.expire_names(),
        Notice::Prune { count } => {
            let mut left = count as usize;
            while left > 0 {
                let numbers = left.min(BATCH);
                let bytes = gathered(numbers * size_of::<u64>(), gather)?;
                let (ids, _) = bytes.as_chunks();
                let ids = ids.iter().map(|id| u64::from_ne_bytes(*id));
                connection.prune(&ids.collect::<BTreeSet<u64>>());
                left -= numbers;
            }
        }
    }
    Ok(())
}

/// Puts the `size` bytes that `gather` brings into the pages of `node`, from
/// `offset` on.
fn store(node: &Arc<Node>, offset: u64, size: usize, gather: Gather<'_>) -> Result<()> {
    node.data()?;
    let end = offset + size as u64;
    if end > node.size() {
        node.was_written(end, size);
    }
    let file_end = node.size();
    let mut at = offset;
    while at < end {
        let len = (PAGE - at % PAGE).min(end - at) as usize;
        let bytes = gathered(len, gather)?;
        store_part(node, at, &bytes, at + len as u64 == file_end)?;
        at += len as u64;
    }
    Ok(())
}

/// Puts `bytes` into the page that `at` is in. One that is not in memory comes
/// there if they are all of it, or all up to the end of the file if they
/// reach that.
fn store_part(node: &Arc<Node>, at: u64, bytes: &[u8], is_end: bool) -> Result<()> {
    let data = node.data()?;
    let (index, within) = (at / PAGE, (at % PAGE) as usize);
    let fill = |page: &Page| {
        let range = within..within + bytes.len();
        contents::fill(page, range, |to| to.copy_from_slice(bytes));
    };
    let is_whole = within == 0 && (bytes.len() == PAGE_SIZE || is_end);
    loop {
        match data.pages.get(index) {
            Lookup::Ready(page) => {
                fill(&page);
                return Ok(());
            }
            // Else what is on its way would take the place of the bytes.
            Lookup::Loading(_, done) => wait_for(&done)?,
            Lookup::Absent if !is_whole => return Ok(()),
            Lookup::Absent => {
                let page = Arc::new(memory::patiently(Page::new)?);
                fill(&page);
                if data.pages.insert(index, page) {
                    return Ok(());
                }
            }
        }
    }
}

/// Sends the server what the pages of `node` have of the bytes `wanted`, up to
/// the first that is not in memory.
fn retrieve(connection: &Arc<Connection>, node: &Arc<Node>, wanted: &Retrieve) -> Result<()> {
    let session = connection.session_now().ok_or(Errno::ENOTCONN)?;
    let data = node.data()?;
    let start = (wanted.offset % PAGE) as usize;
    let most = (wanted.size as usize)
        .min(session.max_write as usize)
        .min(session.max_pages as usize * PAGE_SIZE - start);
    let left = node.size().saturating_sub(wanted.offset);
    let most = most.min(usize::try_from(left).unwrap_or(usize::MAX));
    let mut pages: Vec<Arc<Page>> = Vec::new();
    for index in (wanted.offset / PAGE..).take((start + most).div_ceil(PAGE_SIZE)) {
        let Lookup::Ready(page) = data.pages.get(index) else {
            break;
        };
        pages.push(page);
    }
    let len = most.min((pages.len() * PAGE_SIZE).saturating_sub(start));
    let request = Request::retrieved(node.id, wanted.offset, len as u32);
    let body = Body { pages, start, len };
    connection.send_retrieved(request, body, wanted.unique)
}
