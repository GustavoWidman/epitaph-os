//! What has to hold of swap areas and of the pages there.

use super::{each, find, groups, mounts::check_place, Checked, NO_SPACE};
use crate::{
    parts::{Owner, Run, RunMarks, Space, SwapArea, SwappedPages, SwappedRun},
    section::Section,
    Error, Record, Why,
};

/// The areas, whose files are among those of the filesystems.
pub fn check_areas(record: &Record) -> Result<(), Error> {
    let areas = &record.swap_areas;
    if !areas.is_sorted_by(|one, next| one.priority >= next.priority) {
        return Err(Why::Value("areas out of order").of(SwapArea::NAME));
    }
    // One that is given none later gets the next lower one.
    if areas.last().is_some_and(|last| last.priority == i32::MIN) {
        return Err(Why::Value("no such priority").of(SwapArea::NAME));
    }
    // There are at most so many, as each has a number of its own.
    for (at, area) in areas.iter().enumerate() {
        let is_twice = areas[..at].iter().any(|one| one.number == area.number);
        if is_twice || area.number >= SwapArea::AREAS {
            return Err(Why::Value("no such number").of(SwapArea::NAME));
        }
    }
    each(areas, |area| {
        check_place(record, &area.place)?;
        // The first slot is the header.
        let has = |slots: &[u32]| slots.first() > Some(&0) && slots.last() < Some(&area.slots);
        if !area.lost.is_empty() && !has(&area.lost) {
            return Err("a slot outside the area");
        }
        match area.lost.is_sorted_by(|one, next| one < next) {
            true => Ok(()),
            false => Err("slots out of order"),
        }
    })
}

/// The pages, each of which has one place in memory or in swap.
pub fn check_pages(record: &Record) -> Result<(), Error> {
    let wrong = |why| Why::Value(why).of(SwappedPages::NAME);
    let mut last = (0, 0);
    for part in &record.swapped_pages {
        if part.space < last.0 {
            return Err(wrong("address spaces out of order"));
        }
        if part.space > last.0 {
            last = (part.space, 0);
        }
        for run in &part.runs {
            if run.count == 0 || run.page < last.1 {
                return Err(wrong("pages out of order"));
            }
            let end = run.page.checked_add(run.count.into());
            last.1 = end.ok_or(wrong("a run past the end of all pages"))?;
        }
    }
    each(&record.swapped_pages, |part| {
        let space = find(&record.spaces, |at| at.number, part.space).ok_or(NO_SPACE)?;
        let mut group = 0;
        part.runs.iter().try_for_each(|run| {
            is_mapped(space, run)?;
            is_in_area(record, run)?;
            if run.group != group {
                group = run.group;
                groups::is_there_or_forgotten(record, group)?;
            }
            Ok(())
        })
    })?;
    are_not_in_memory(record).map_err(wrong)
}

/// Whether one mapping has all pages of `run`, for its program alone.
fn is_mapped(space: &Space, run: &SwappedRun) -> Checked {
    super::is_mapped(
        space,
        &Run {
            page: run.page,
            frame: 0,
            count: run.count,
            marks: RunMarks::default(),
        },
    )
}

fn is_in_area(record: &Record, run: &SwappedRun) -> Checked {
    let area = record.swap_areas.iter().find(|at| at.number == run.area);
    let area = area.ok_or("no such area")?;
    let end = run.slot.checked_add(run.count);
    match run.slot > 0 && end.is_some_and(|end| end <= area.slots) {
        true => Ok(()),
        false => Err("a slot outside the area"),
    }
}

/// Both kinds of runs are in the order of their address spaces and pages.
fn are_not_in_memory(record: &Record) -> Checked {
    let in_memory = record.runs.iter().filter_map(|runs| match runs.owner {
        Owner::Space(space) => Some((space, &runs.runs)),
        Owner::Object(_) => None,
    });
    let mut in_memory = in_memory
        .flat_map(|(space, runs)| runs.iter().map(move |run| (space, run)))
        .peekable();
    for part in &record.swapped_pages {
        for run in &part.runs {
            let is_before = |(space, own): &(u32, &Run)| {
                (*space, own.page + u64::from(own.count) - 1) < (part.space, run.page)
            };
            while in_memory.next_if(is_before).is_some() {}
            let end = (part.space, run.page + u64::from(run.count));
            if in_memory
                .peek()
                .is_some_and(|(space, own)| (*space, own.page) < end)
            {
                return Err("a page that is in memory, too");
            }
        }
    }
    Ok(())
}
