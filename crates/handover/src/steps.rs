//! What took how long on the way from one kernel to the next, for the log of
//! that one. The last kernel has it in the [page](crate::page) that leads to
//! everything else, behind what every kernel reads. Nobody needs it to go on,
//! so what is damaged or of another version is as if it were not there.

use crate::{page::Page, section::Sum, PAGE_SIZE};

/// Where it is in the page.
const START: usize = 1024;
/// The last digit goes up when the bytes change.
const MAGIC: [u8; 8] = *b"EPISTEP1";
/// The magic, the checksum of all that follows it, how many steps there are and
/// when the first one began.
const HEAD: usize = 24;
/// The bytes of a name.
const NAME: usize = 32;
/// The name, when it was over, and how many reads and writes.
const ENTRY: usize = NAME + 16;
/// How many steps the page has room for.
pub const LEFT: usize = (PAGE_SIZE - START - HEAD) / ENTRY;
/// The same with those of the next kernel.
pub const MOST: usize = 2 * LEFT;

/// A step, which begins where the one before it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Step {
    /// Ends with zeros if it is shorter.
    name: [u8; NAME],
    /// The counter of the CPU when it was over.
    end: u64,
    /// How many of them the disks were done with meanwhile.
    reads: u32,
    writes: u32,
}

/// The steps from when programs stand still, by the counter of the CPU, which
/// goes on from one kernel to the next. They are too many for a stack frame, so
/// they are made and read where they are.
pub struct Steps {
    begin: u64,
    count: usize,
    /// How many of `all` there may be.
    room: usize,
    all: [Step; MOST],
}

/// What one of them took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Took {
    name: [u8; NAME],
    pub ticks: u64,
    pub reads: u32,
    pub writes: u32,
}

impl Steps {
    pub const NONE: Self = Self {
        begin: 0,
        count: 0,
        room: LEFT,
        all: [Step {
            name: [0; NAME],
            end: 0,
            reads: 0,
            writes: 0,
        }; MOST],
    };

    /// Forgets all of them. The first one begins when the counter reads `begin`.
    pub fn start(&mut self, begin: u64) {
        (self.begin, self.count, self.room) = (begin, 0, LEFT);
    }

    /// Adds the step `name`, which is over when the counter reads `end`. A name
    /// is cut off where it gets too long. Once there is no more room the last
    /// step takes in those that follow.
    pub fn add(&mut self, name: &str, end: u64, [reads, writes]: [u32; 2]) {
        if self.count == self.room {
            let last = &mut self.all[self.count - 1];
            last.end = end;
            last.reads = last.reads.saturating_add(reads);
            last.writes = last.writes.saturating_add(writes);
            return;
        }
        let cut = &name[..name.floor_char_boundary(NAME)];
        let mut name = [0; NAME];
        name[..cut.len()].copy_from_slice(cut.as_bytes());
        self.all[self.count] = Step {
            name,
            end,
            reads,
            writes,
        };
        self.count += 1;
    }

    /// The counter when the first step began.
    pub fn begin(&self) -> u64 {
        self.begin
    }

    /// What the step at `at` took, if there are as many.
    pub fn took(&self, at: usize) -> Option<Took> {
        let steps = &self.all[..self.count];
        let step = steps.get(at)?;
        let begin = at.checked_sub(1).map_or(self.begin, |at| steps[at].end);
        Some(Took {
            name: step.name,
            ticks: step.end.saturating_sub(begin),
            reads: step.reads,
            writes: step.writes,
        })
    }

    /// From when programs stand still to the end of the last step.
    pub fn ticks(&self) -> u64 {
        let all = (0..self.count).filter_map(|at| self.took(at));
        all.map(|took| took.ticks).sum()
    }

    /// Puts them into the rest of `page`, as many as fit.
    pub fn write(&self, page: &mut Page) {
        let steps = &self.all[..self.count.min(LEFT)];
        let bytes = &mut page[START..];
        bytes[12..16].copy_from_slice(&(steps.len() as u32).to_le_bytes());
        bytes[16..HEAD].copy_from_slice(&self.begin.to_le_bytes());
        let (entries, _) = bytes[HEAD..].as_chunks_mut::<ENTRY>();
        for (entry, step) in entries.iter_mut().zip(steps) {
            entry[..NAME].copy_from_slice(&step.name);
            entry[NAME..NAME + 8].copy_from_slice(&step.end.to_le_bytes());
            entry[NAME + 8..NAME + 12].copy_from_slice(&step.reads.to_le_bytes());
            entry[NAME + 12..].copy_from_slice(&step.writes.to_le_bytes());
        }
        let sum = Sum::of(&bytes[12..]).checksum;
        bytes[8..12].copy_from_slice(&sum.to_le_bytes());
        bytes[..8].copy_from_slice(&MAGIC);
    }

    /// Goes on from what the last kernel put into `page`, with room for the steps
    /// of this one. There is `None` and nothing changes if it put none there.
    pub fn go_on_from(&mut self, page: &Page) -> Option<()> {
        let bytes = &page[START..];
        let u32_at =
            |bytes: &[u8], at: usize| Some(u32::from_le_bytes(*bytes[at..].first_chunk()?));
        let u64_at =
            |bytes: &[u8], at: usize| Some(u64::from_le_bytes(*bytes[at..].first_chunk()?));
        if bytes[..8] != MAGIC || u32_at(bytes, 8)? != Sum::of(&bytes[12..]).checksum {
            return None;
        }
        let count = u32_at(bytes, 12)? as usize;
        let begin = u64_at(bytes, 16)?;
        let (entries, _) = bytes[HEAD..].as_chunks::<ENTRY>();
        for (step, entry) in self.all.iter_mut().zip(entries.get(..count)?) {
            *step = Step {
                name: *entry.first_chunk()?,
                end: u64_at(entry, NAME)?,
                reads: u32_at(entry, NAME + 8)?,
                writes: u32_at(entry, NAME + 12)?,
            };
        }
        (self.begin, self.count, self.room) = (begin, count, MOST);
        Some(())
    }
}

impl Took {
    /// Without what is no text, if another kernel wrote it.
    pub fn name(&self) -> &str {
        let len = self.name.iter().position(|&byte| byte == 0);
        let name = &self.name[..len.unwrap_or(NAME)];
        name.utf8_chunks().next().map_or("", |chunk| chunk.valid())
    }
}
