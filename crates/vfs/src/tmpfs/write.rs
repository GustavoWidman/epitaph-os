//! Writes to a tmpfs file, straight from the writer's buffer into pages.

use alloc::sync::Arc;

use super::{Body, Data, Node};
use crate::{Errno, Page, Result, PAGE_SIZE};

/// How many pages a write fills before it puts them in the file.
const BATCH: usize = 16;
const BATCH_BYTES: usize = BATCH * PAGE_SIZE;

/// A piece of a write that lies in one page.
struct Piece {
    page: Option<Arc<Page>>,
    /// Whether the file does not have the page yet.
    new: bool,
    in_page: usize,
    len: usize,
}

impl Piece {
    const NONE: Piece = Piece {
        page: None,
        new: false,
        in_page: 0,
        len: 0,
    };
}

/// Has `fill` write `len` bytes at `offset` of `node`, whose `writer` lock
/// the caller holds, as [`Inode::write_from`](crate::Inode::write_from)
/// does. `fill` runs with the file's lock let go, so it may fault on a
/// mapping of this same file.
pub fn write(
    node: &Node,
    offset: u64,
    len: usize,
    fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
) -> Result<usize> {
    let mut done = 0;
    while done < len {
        let at = offset + done as u64;
        let in_batch = (at % BATCH_BYTES as u64) as usize;
        let part = (BATCH_BYTES - in_batch).min(len - done);
        match write_batch(node, at, part, &mut |from, dst| fill(done + from, dst)) {
            Ok(written) => {
                done += written;
                if written < part {
                    break;
                }
            }
            Err(err) if done == 0 => return Err(err),
            Err(_) => break,
        }
    }
    Ok(done)
}

/// Writes what lies in one batch. Fails only if that is nothing.
fn write_batch(
    node: &Node,
    offset: u64,
    len: usize,
    fill: &mut dyn FnMut(usize, &mut [u8]) -> Result<usize>,
) -> Result<usize> {
    let page_size = PAGE_SIZE as u64;
    let first = offset / page_size;
    let range = first..(offset + len as u64).div_ceil(page_size);
    let mut pieces = [const { Piece::NONE }; BATCH];
    let pieces = &mut pieces[..(range.end - range.start) as usize];
    let mut room = with_data(node, |data| {
        let mut there = 0;
        for (index, page) in data.pages.range(range.clone()) {
            pieces[(index - first) as usize].page = Some(page.clone());
            there += 1;
        }
        node.fs.pages.take(range.end - range.start - there)
    })?;

    let mut done = 0;
    let mut result = Ok(());
    for piece in pieces.iter_mut() {
        piece.in_page = ((offset + done as u64) % page_size) as usize;
        let want = (PAGE_SIZE - piece.in_page).min(len - done);
        piece.len = want;
        match fill_piece(node, piece, &mut room, &mut |dst| fill(done, dst)) {
            Ok(filled) => {
                done += filled;
                if filled < want {
                    break;
                }
            }
            Err(err) => {
                result = Err(err);
                break;
            }
        }
    }

    let now = node.now();
    let mut state = node.change();
    let Body::Regular(data) = &mut state.body else {
        unreachable!("a regular file stays one");
    };
    for (index, piece) in range.zip(pieces) {
        if !piece.new {
            continue;
        }
        let page = piece.page.take().expect("a new piece has its page");
        match data.pages.get(index) {
            // A store to a mapping of the file filled the hole.
            Some(there) => {
                let range = piece.in_page..piece.in_page + piece.len;
                page.copy_to(there, range.clone());
                node.fs.host.page_written(there, range);
                room += 1;
            }
            None => data.pages.add(index, page),
        }
    }
    if done > 0 {
        data.size = data.size.max(offset + done as u64);
        let now = state.time_of_change(now, &*node.fs.host);
        (state.mtime, state.ctime) = (now, now);
    }
    drop(state);
    node.fs.pages.give(room);
    match done {
        0 => Err(result.err().unwrap_or(Errno::EFAULT)),
        _ => Ok(done),
    }
}

/// Fills `piece`, in a new page that takes one of `room` if the file has
/// none there. Returns how many bytes there were, fewer than the piece has
/// when no more can be read.
fn fill_piece(
    node: &Node,
    piece: &mut Piece,
    room: &mut u64,
    fill: &mut dyn FnMut(&mut [u8]) -> Result<usize>,
) -> Result<usize> {
    let page = match &piece.page {
        Some(page) => page.clone(),
        None if *room == 0 => return Err(Errno::ENOSPC),
        None => Arc::new(node.fs.host.page()?),
    };
    // SAFETY: the range lies inside the page, which the Arc keeps alive. Those
    // who read the file or map it see the old bytes or the new.
    let bytes =
        unsafe { core::slice::from_raw_parts_mut(page.as_ptr().add(piece.in_page), piece.len) };
    let filled = fill(bytes)?.min(piece.len);
    if piece.page.is_none() && filled > 0 {
        page.zero(0..piece.in_page);
        page.zero(piece.in_page + filled..PAGE_SIZE);
        *room -= 1;
        *piece = Piece {
            page: Some(page),
            new: true,
            in_page: piece.in_page,
            len: filled,
        };
    } else if filled > 0 {
        let range = piece.in_page..piece.in_page + filled;
        node.fs.host.page_written(&page, range);
    }
    Ok(filled)
}

fn with_data<T>(node: &Node, get: impl FnOnce(&mut Data) -> T) -> Result<T> {
    match &mut node.state.lock().body {
        Body::Regular(data) => Ok(get(data)),
        _ => Err(Errno::EINVAL),
    }
}
