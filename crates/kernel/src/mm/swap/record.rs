//! Swap areas and the pages there in the form that the next kernel reads, and
//! made from it.
//!
//! What an area holds stays on its disk. A page of a program that is in no
//! frame is recorded by its slot, and one whose slot still has a frame by that
//! frame, as if it had never been out. So the next kernel starts without a page
//! in the swap cache, and a write that is under way meanwhile is to a slot that
//! is free there.
//!
//! Only private memory goes to swap, so all entries that name slots are in
//! address spaces. The kernel that leaves counts those that it finds and
//! compares them with its slots. The next one marks the slots of all of them
//! before it makes the first address space, and the areas take no page before
//! the last one is there.

use alloc::{string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, Ordering};

use ::swap::Entry;
use abi::Errno;
use handover::{
    parts::{Owner, Place, SwapArea, SwapDisk, SwappedPages, SwappedRun},
    Record, Why,
};
use vfs::{Dev, Path};

use super::{area::Opened, for_each_area, frame_of, writer, Area};
use crate::{
    block::{self, known, Backend, BlockDevice},
    cgroup::memory,
    fs::places::{self, Places},
    kexec::{
        kept::{Kept, Page},
        memory::{bytes_of, gather, list_of, make_room, push},
        programs::refused,
    },
    log,
    mm::frame,
    sched::reschedule_if_needed,
};

/// Whether pages stay where they are.
static IS_HELD: AtomicBool = AtomicBool::new(false);

/// No page of a program goes to swap while this is there. Whoever takes the
/// lock of an address space afterwards sees what it has there for good, as
/// pages go with that lock held.
pub struct Held(());

impl Held {
    pub fn begin() -> Self {
        IS_HELD.store(true, Ordering::Release);
        Self(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        IS_HELD.store(false, Ordering::Release);
        writer::has_hope_again();
    }
}

pub(super) fn is_held() -> bool {
    IS_HELD.load(Ordering::Acquire)
}

/// Why the next kernel cannot go on with `area`, if it cannot.
pub fn in_the_way(area: &Area) -> Option<&'static str> {
    let is_made = !matches!(area.device().disk.driver, Backend::Hardware(_));
    // The disk is not there under the next kernel.
    let of_disk = is_made.then_some("is on a disk that is made of others");
    let of_place = || places::in_the_way(&area.path).map(|_| "has a name that does not go on");
    let of_swapoff = || (!area.is_taking()).then_some("goes off");
    of_disk.or_else(of_swapoff).or_else(of_place)
}

/// All areas, in the order in which pages go to them.
pub fn areas() -> Result<Vec<Arc<Area>>, Errno> {
    let mut all = Vec::new();
    gather(&mut all, |take| for_each_area(take))?;
    Ok(all)
}

impl Area {
    /// Fails, with the reason, unless another kernel finds the area on its disk
    /// as `swapon` found it here. `asks` is as in
    /// [`known::is_unmistakable`].
    pub fn check_at_rest(&self, asks: impl Fn(&str)) -> Result<(), String> {
        let device = self.device();
        if !device.takes_writes() {
            return Err("the disk cannot be written".into());
        }
        match self.header_again() {
            Ok(header) if header == self.header => {}
            Ok(_) => return Err("the swap area has another header than at swapon".into()),
            Err(why) => return Err(alloc::format!("the swap area cannot be read: {why:?}")),
        }
        if self.is_file {
            // Its filesystem was looked at.
            return Ok(());
        }
        known::is_in_table(device, device.bytes())?;
        let mark = crate::fs::resume::Mark::Swap(self.header);
        known::is_unmistakable(device, device.bytes(), mark, asks)
    }

    fn recorded(&self, places: &mut Places<'_>) -> Result<SwapArea, Errno> {
        let mut lost = Vec::new();
        gather(&mut lost, |take| self.each_lost(|slot| take(&slot)))?;
        Ok(SwapArea {
            number: self.index as u32,
            place: places.place(&self.path)?,
            priority: self.priority,
            slots: self.slots.lock().len(),
            header: self.header,
            pieces: self.pieces(),
            lost,
            disk: (!self.is_file)
                .then(|| disk_of(self.device()))
                .transpose()?,
        })
    }
}

fn disk_of(device: &Arc<BlockDevice>) -> Result<SwapDisk, Errno> {
    let partition = device.partition.as_ref().map_or(0, |at| at.number);
    let whole = block::whole_of(device).ok_or(Errno::ENXIO)?;
    Ok(SwapDisk {
        name: bytes_of(device.disk.name.as_bytes())?,
        disk: whole.dev.encode(),
        is_disk_protected: whole.is_protected(),
        partition,
        device: device.dev.encode(),
        is_protected: partition != 0 && device.is_protected(),
        len: device.bytes(),
    })
}

/// The pages in swap of the address spaces that go on.
pub struct Leaving {
    areas: Vec<Counted>,
    /// Until [`Leaving::finish`], the runs have the accounts that pay instead
    /// of the groups.
    pages: Vec<SwappedPages>,
}

struct Counted {
    area: Arc<Area>,
    /// How many entries that name its slots were found.
    entries: u64,
}

impl Leaving {
    /// Adds the areas to `record`. No page goes there or comes from there.
    pub fn of(places: &mut Places<'_>, record: &mut Record) -> Result<Self, Errno> {
        let areas = areas()?;
        let mut counted = list_of(areas.len())?;
        for area in areas {
            push(&mut record.swap_areas, area.recorded(places)?)?;
            counted.push(Counted { area, entries: 0 });
        }
        Ok(Self {
            areas: counted,
            pages: Vec::new(),
        })
    }

    /// Has the next `more` pages of the address space `space` need no memory.
    /// Those before it have all of theirs.
    pub fn make_room(&mut self, space: u32, more: usize) -> Result<(), Errno> {
        if self.areas.is_empty() {
            return Ok(());
        }
        let fits = |last: &SwappedPages| {
            last.space == space && last.runs.len() + more <= SwappedPages::MOST
        };
        if !self.pages.last().is_some_and(fits) {
            let runs = Vec::new();
            push(&mut self.pages, SwappedPages { space, runs })?;
        }
        let last = self.pages.last_mut().expect("one was there or came");
        make_room(&mut last.runs, more)
    }

    /// Adds the page with the number `page` of `space`, which is at `entry`. It
    /// goes to `kept` if a frame still has it. The rest is as in [`Kept::add`],
    /// and there is room for it.
    pub fn add(
        &mut self,
        space: u32,
        page: u64,
        entry: Entry,
        begins: bool,
        kept: &mut Kept,
    ) -> Result<(), Errno> {
        let mut areas = self.areas.iter_mut();
        let counted = areas.find(|counted| counted.area.index == entry.area());
        let counted = counted.ok_or_else(|| refused(&"a page in a swap area that is off"))?;
        counted.entries += 1;
        let slot = entry.slot();
        let (state, owner) = {
            let slots = counted.area.slots.lock();
            let state = slots.get(slot);
            if state.count() == 0 || state.is_reading() {
                drop(slots);
                refused(&"a page that is on its way from swap");
                return Err(Errno::EBUSY);
            }
            if let Some(pfn) = state.frame() {
                // It stays when the write of it ends.
                frame::page_info(frame_of(pfn)).get();
            }
            (state, slots.owner(slot))
        };
        if let Some(pfn) = state.frame() {
            let frame = frame_of(pfn);
            let added = kept.add(&Owner::Space(space), page, Page::Copied(frame), begins);
            frame::put_frames(frame);
            return added;
        }
        let run = SwappedRun {
            page,
            area: entry.area() as u32,
            slot,
            count: 1,
            group: owner.into(),
        };
        let runs = &mut self.pages.last_mut().ok_or(Errno::EINVAL)?.runs;
        match runs.last_mut() {
            Some(last) if !begins && goes_on_in(last, &run) => last.count += 1,
            _ => push(runs, run)?,
        }
        Ok(())
    }

    /// Adds the pages of all address spaces to `record`. `EBUSY` if anything
    /// else names a slot.
    pub fn finish(mut self, record: &mut Record) -> Result<(), Errno> {
        for Counted { area, entries } in &self.areas {
            let named = area.slots.lock().entries();
            if named != *entries {
                refused(&format_args!(
                    "{} pages of programs are in swap on {}, and {named} are taken there",
                    entries,
                    area.disk()
                ));
                return Err(Errno::EBUSY);
            }
        }
        self.pages.retain(|part| !part.runs.is_empty());
        let mut payer = (0, 0);
        for part in &mut self.pages {
            for run in &mut part.runs {
                if run.group != payer.0 {
                    let group = match run.group {
                        0 => 0,
                        account => memory::group_of(account as u32),
                    };
                    payer = (run.group, group);
                }
                run.group = payer.1;
            }
            reschedule_if_needed();
        }
        record.swapped_pages = self.pages;
        Ok(())
    }
}

fn goes_on_in(run: &SwappedRun, next: &SwappedRun) -> bool {
    let count = run.count;
    (run.area, run.group) == (next.area, next.group)
        && run.slot + count == next.slot
        && run.page + u64::from(count) == next.page
}

/// Has the areas of `record` be on again, with a mark on each slot that a page
/// of a program is in. No page goes there before [`go_on`]. The groups are
/// there, and `find` gives the file at a place.
pub fn arrive(
    record: &Record,
    mut find: impl FnMut(&Place) -> Result<Path, Why>,
) -> Result<(), Why> {
    let mut areas = list_of(record.swap_areas.len()).map_err(|_| Why::NoMemory)?;
    for left in &record.swap_areas {
        // Without `..`, as whoever adds a field has to see to it here.
        let SwapArea {
            number,
            place,
            priority,
            slots,
            header,
            pieces,
            lost,
            disk,
        } = left;
        let device = match disk {
            // It was waited for.
            Some(disk) => {
                let device = block::device(Dev::decode(disk.device));
                Some(device.ok_or(Why::Value("an area whose disk is gone"))?)
            }
            None => None,
        };
        let opened = Opened::again(find(place)?, device).map_err(|why| match why {
            Errno::ENOMEM => Why::NoMemory,
            _ => Why::Value("an area that cannot be used"),
        })?;
        if (opened.header, opened.slots.len(), opened.pieces()) != (*header, *slots, *pieces) {
            return Err(Why::Value("an area that is not as it was left"));
        }
        areas.push(opened.enter_again(*number as usize, *priority, lost)?);
    }
    /// The slots that are marked at a time.
    const AT_ONCE: u32 = 512;
    let mut payer = (0, None);
    let mut pages = 0;
    for run in record.swapped_pages.iter().flat_map(|part| &part.runs) {
        let area = areas.iter().find(|area| area.index as u32 == run.area);
        let area = area.ok_or(Why::Value("no such area"))?;
        if payer.0 != run.group {
            payer = (run.group, memory::account_of(run.group));
        }
        let owner = payer.1.as_ref().map_or(0, |account| account.owner.number());
        let end = run.slot + run.count;
        for first in (run.slot..end).step_by(AT_ONCE as usize) {
            let mut new = 0;
            {
                let mut slots = area.slots.lock();
                for slot in first..end.min(first + AT_ONCE) {
                    let is_new = slots.go_on(slot, owner);
                    new += u64::from(is_new.ok_or(Why::Value("a slot that holds nothing"))?);
                }
            }
            if let Some(account) = &payer.1 {
                account.charge_swap(new);
            }
            pages += new;
            reschedule_if_needed();
        }
    }
    if !areas.is_empty() {
        log!(
            Info,
            "Epitaph goes on with {} swap areas and {pages} pages there",
            areas.len()
        );
    }
    Ok(())
}

/// Has the areas of the last kernel take pages, once all address spaces are
/// there that name slots.
pub fn go_on() {
    super::area::open_all();
}
