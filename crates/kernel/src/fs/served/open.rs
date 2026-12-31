//! Open files whose contents a server has: reading and writing them
//! through the pages in memory.

use alloc::{sync::Arc, vec::Vec};
use core::{ops::Range, sync::atomic::Ordering};

use abi::Errno;
use vfs::{ahead::Nearby, Page, PAGE_SIZE};

use super::{
    data::{wait_for, Arriving, Data, PAGE},
    file::{Served, Span},
    part::{parts, Fill, Part},
};
use crate::{block::pages::Lookup, cgroup::memory, mm::contents};

type Result<T> = core::result::Result<T, Errno>;
pub type Sink<'a> = &'a mut dyn FnMut(&[u8]) -> Result<usize>;

/// How many pages a reader has asked for at once, at most.
const MOST_WANTED: u64 = 256;

/// An open file that pages come from a server and go to it through.
pub trait OpenFile: Send + Sync + Sized + 'static {
    type File: Served<Open = Self>;

    fn file(&self) -> &Arc<Self::File>;

    /// How many bytes one request reads at most.
    fn read_limit(&self) -> Result<usize>;

    /// How many bytes to read ahead of a reader at most.
    fn readahead(&self) -> Result<u64>;

    /// Whether the server has more to do than it gets done, so that nobody
    /// should ask it for what is not needed yet.
    fn is_congested(&self) -> bool;

    /// Whether who waits for the server to read may give way to a rest of all
    /// programs, as it is asked again afterwards.
    const LETS_GO: bool;

    /// Reads `pages` from the server. If the caller `waits`, the result is the
    /// server's; otherwise it may come before the pages do.
    fn read(self: &Arc<Self>, pages: Arriving, waits: bool) -> Result<()>;

    /// Sends `pages`, which start with page `first` of the file and changed,
    /// to the server. Waits for nothing. Those past the end of the file are
    /// left out.
    fn write_pages(self: &Arc<Self>, first: u64, pages: Vec<Arc<Page>>, span: Span<Self::File>);

    /// Starts to read the pages of `range` that are not in memory. Those that
    /// a change is on its way to are left for who wants them.
    fn load(self: &Arc<Self>, range: Range<u64>) -> Result<()> {
        let file = self.file();
        let data = file.data()?;
        let range = range.start..range.end.min(file.size().div_ceil(PAGE));
        if range.is_empty() || data.has_span(&(range.start * PAGE..range.end * PAGE)) {
            return Ok(());
        }
        let most = (self.read_limit()? / PAGE_SIZE).max(1);
        let mut next = range.start;
        while let Some(pages) = data.claim(next..range.end, most)? {
            next = pages.first + pages.pages.len() as u64;
            self.read(pages, false)?;
        }
        Ok(())
    }

    /// Starts to read pages that somebody may want soon, unless the server is
    /// behind already. One that cannot be read fails who wants it.
    fn load_ahead(self: &Arc<Self>, range: Range<u64>) {
        if !self.is_congested() {
            let _ = self.load(range);
        }
    }

    /// The page at `index`, which is read with others of `wanted` if it is
    /// not in memory.
    fn page(self: &Arc<Self>, index: u64, wanted: Range<u64>) -> Result<Arc<Page>> {
        let data = self.file().data()?;
        let mut was_tried = false;
        loop {
            match data.pages.get(index) {
                Lookup::Ready(page) => return Ok(page),
                Lookup::Loading(page, done) => {
                    wait_for(&done, Self::LETS_GO)?;
                    if done.succeeded() {
                        return Ok(page);
                    }
                }
                Lookup::Absent => {
                    let end = wanted.end.clamp(index + 1, index + MOST_WANTED);
                    data.wait_for_spans(index * PAGE..end.saturating_mul(PAGE))?;
                    // What the server says to one request alone is the error.
                    if was_tried {
                        if let Some(page) = read_page(self, data, index)? {
                            return Ok(page);
                        }
                    } else if let Err(err @ (Errno::EINTR | Errno::ENOMEM)) = self.load(index..end)
                    {
                        return Err(err);
                    }
                    was_tried = true;
                }
            }
        }
    }

    /// Reads up to `len` bytes at `offset` through the pages in memory, as far
    /// as the file is known to go.
    fn read_cached(self: &Arc<Self>, offset: u64, len: usize, sink: Sink<'_>) -> Result<usize> {
        let file = self.file();
        let data = file.data()?;
        let size = file.size();
        if offset >= size || len == 0 {
            return Ok(0);
        }
        let len = len.min(usize::try_from(size - offset).unwrap_or(usize::MAX));
        let (first, last) = (offset / PAGE, (offset + len as u64 - 1) / PAGE);
        let most = self.readahead()? / PAGE;
        let (wanted, ahead) = data.reads.lock().plan(first, last, most);
        if let Some(ahead) = ahead {
            // First what is wanted now, for a server that does one at a time.
            let _ = self.load(wanted.clone());
            self.load_ahead(ahead);
        }
        let mut done = 0;
        while done < len {
            let at = offset + done as u64;
            let (index, within) = (at / PAGE, (at % PAGE) as usize);
            let piece = self.page(index, wanted.clone()).and_then(|page| {
                // The server may have said by now that the file ends before.
                let left = file.size().saturating_sub(at);
                let most = (PAGE_SIZE - within).min(len - done);
                let chunk = most.min(usize::try_from(left).unwrap_or(usize::MAX));
                if chunk == 0 {
                    return Ok((0, true));
                }
                sink(contents::bytes(&page, within..within + chunk))
                    .map(|taken| (taken, taken < chunk))
            });
            match piece {
                Ok((taken, is_over)) => {
                    done += taken;
                    if is_over {
                        break;
                    }
                }
                Err(err) if done == 0 => return Err(err),
                Err(_) => break,
            }
        }
        Ok(done)
    }

    /// Brings the page at `index` into memory for a mapping, with some around
    /// it.
    fn load_mapped(self: &Arc<Self>, index: u64, nearby: Nearby) -> Result<()> {
        let file = self.file();
        let data = file.data()?;
        if index >= file.size().div_ceil(PAGE) {
            return Err(Errno::ENXIO);
        }
        data.pages.stand_by(index);
        let mut wanted = index..index + 1;
        if matches!(data.pages.get(index), Lookup::Absent) {
            let runs = data.runs.load(Ordering::Relaxed);
            let most = self.readahead()? / PAGE;
            (wanted, _) = {
                let mut faults = data.faults.lock();
                let (marks, faults) = &mut *faults;
                faults.plan(marks, index, nearby, runs, most)
            };
            let _ = self.load(wanted.clone());
        }
        self.page(index, index..index + 1).map(drop)
    }

    /// Copies the bytes of `range` into the pages in memory alone, for a caller
    /// who has the turn to change the file. Returns how many `fill` brought.
    fn write_kept(self: &Arc<Self>, range: Range<u64>, fill: Fill<'_>) -> Result<usize> {
        let file = self.file();
        let data = file.data()?;
        let old = file.size();
        if range.start > old {
            file.zero_rest(old);
        }
        let mut done = 0;
        let mut result = Err(Errno::EFAULT);
        for part in parts(range) {
            match keep_part(self, data, &part, done, fill) {
                Ok(copied) => {
                    done += copied;
                    if copied < part.len() {
                        break;
                    }
                }
                Err(err) => {
                    result = Err(err);
                    break;
                }
            }
        }
        if done == 0 {
            return result;
        }
        file.touched();
        Ok(done)
    }

    /// A shared mapping is about to store to page `index`. The caller waited
    /// for room for it.
    fn will_store(self: &Arc<Self>, index: u64) -> Result<()> {
        let file = self.file();
        let data = file.data()?;
        loop {
            if index >= file.size().div_ceil(PAGE) {
                return Err(Errno::ENXIO);
            }
            if file.mark(data, self, index, None) {
                break;
            }
            self.page(index, index..index + 1)?;
        }
        file.touched();
        Ok(())
    }
}

/// Reads one page, and waits for it. `None` if somebody else does.
fn read_page<O: OpenFile>(open: &Arc<O>, data: &Data, index: u64) -> Result<Option<Arc<Page>>> {
    let Some(pages) = data.claim(index..index + 1, 1)? else {
        return Ok(None);
    };
    let page = pages.pages.first().cloned();
    open.read(pages, true)?;
    Ok(page)
}

/// Copies one part, from byte `done` of the write on, and counts its page
/// as changed.
fn keep_part<O: OpenFile>(
    open: &Arc<O>,
    data: &Data,
    part: &Part,
    done: usize,
    fill: Fill<'_>,
) -> Result<usize> {
    let file = open.file();
    let start = part.index * PAGE;
    let mut had = None;
    loop {
        let (page, is_new) = match data.pages.get(part.index) {
            Lookup::Ready(page) => (page, false),
            Lookup::Loading(_, end) => {
                wait_for(&end, O::LETS_GO)?;
                continue;
            }
            // Nothing of it is the server's to say.
            Lookup::Absent if part.is_whole() || start >= file.size() => {
                (Arc::new(memory::patiently(Page::new)?), true)
            }
            Lookup::Absent => (open.page(part.index, part.index..part.index + 1)?, false),
        };
        let copied = part.fill(&page, done, &had, fill)?;
        // The rest of a whole page is not known.
        if copied == 0 || is_new && part.is_whole() && copied < PAGE_SIZE {
            return Ok(0);
        }
        // The size first, as nothing past it is written back.
        file.grows_to(start + (part.within.start + copied) as u64);
        let is_in = !is_new || data.pages.insert(part.index, page.clone());
        if is_in && file.mark(data, open, part.index, Some(&page)) {
            return Ok(copied);
        }
        // Somebody brought it in first, or it was dropped meanwhile, as
        // the server had it.
        had = Some((page, copied));
    }
}
