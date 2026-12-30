const MS: u64 = 1_000_000;

/// A time in which swap has little room or none and memory is short, so that
/// in the end nothing is left to give but pages of files.
///
/// It keeps a part of those from programs that take more, as Linux's MGLRU does
/// with `min_ttl_ms`. Whoever only reads may still have one page of a file for
/// another. It is over once nobody got more memory for a while, or once no more
/// than that part was left for longer and programs still take more: they would
/// only read their pages again, and the one that takes the memory would go on.
/// Times are in ns.
pub struct Need {
    /// The most pages of files there were in this period and the one before,
    /// what programs held then, and when this one began.
    most: [(u64, u64); 2],
    began: u64,
    /// For how long memory was short, for how long of that there were too few
    /// pages of files, and the last look.
    short_for: u64,
    low_for: Option<u64>,
    seen: u64,
    /// The most pages that programs held when they last had taken more, and
    /// when that was.
    held: u64,
    grown: u64,
    /// For how long nobody got what they asked for, less the time in which
    /// someone did or nobody asked, when the last attempt ended, and whether
    /// whoever made it still goes without.
    stuck_for: u64,
    asked: u64,
    is_waiting: bool,
    /// Whether someone found enough, and the counts of dropped pages as the
    /// first look after that found them, and when that was.
    has_found: bool,
    found: Option<([u32; 2], u64)>,
    /// Whether the pages that were dropped after that were in use.
    come_back: bool,
    /// For how long somebody waited for servers, and the last look at that.
    served_for: u64,
    served: u64,
}

/// The pages of a machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Memory {
    pub all: u64,
    /// Those of files.
    pub files: u64,
    /// Those in memory that programs hold for themselves. What goes to swap
    /// is not taken from the files.
    pub programs: u64,
}

/// What a look at a [`Need`] finds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Look {
    /// How many pages of files are to stay: none unless programs took the
    /// others and take more.
    pub kept: u64,
    /// Whether a process is to end.
    pub is_over: bool,
}

impl Default for Need {
    fn default() -> Self {
        Self::new()
    }
}

impl Need {
    /// The part of the memory that is kept for files. With a sixty-fourth, as
    /// without swap, hundreds of processes only wait for their code.
    const KEPT: u64 = 8;
    /// The part of the files there were that may go, if that leaves less than
    /// [`Need::KEPT`]. Where a program goes through a large file, new pages
    /// come for those that go, and it never gets to this.
    const GONE: u64 = 3;
    /// How long a period lasts for which the most files count. What went
    /// slower than that was not taken by one that takes all.
    const PERIOD: u64 = 10_000 * MS;
    /// How long there are too few before it is over.
    const LONGEST: u64 = 1500 * MS;
    /// How often programs must take more meanwhile, and at least which part of
    /// the memory. The time in which they took less is taken from the rest: if
    /// it lasts, whoever wanted more has it. While the pages that go are read
    /// again right away the time stays as it is, as whoever wanted more may
    /// still go without.
    const GROWN: u64 = 500 * MS;
    const GROWN_BY: u64 = 1024;
    /// For how long the files are kept after programs took more. Less than
    /// [`Need::STUCK`], as those that only read get nothing meanwhile.
    const HOLDS: u64 = 250 * MS;
    /// How long memory is short before it is over in any case: a turn of the
    /// clock over the pages that programs map, of a second at least, and the
    /// time to go through them. All that nobody used have gone by then.
    const TURN: u64 = 1250 * MS;
    /// How long nobody gets anything before it is over, and the most of that
    /// which is remembered.
    const STUCK: u64 = 500 * MS;
    const STUCK_MOST: u64 = 750 * MS;
    /// The most that the time between two looks counts, if someone was short
    /// of memory meanwhile: whoever was could not run for the rest. That says
    /// neither that there is enough now nor that there was too little. A longer
    /// pause in which nobody was short does not count at all.
    const APART: u64 = 250 * MS;
    /// How long servers that take pages of files put off the end, and how long
    /// nobody waits for one before that starts over.
    const SERVED: u64 = 1500 * MS;
    const UNSERVED: u64 = 1000 * MS;
    /// How many rounds that is at least, however long one takes: a machine that
    /// stands still in one of them has the servers wait as well.
    const ROUNDS: u64 = 3;
    /// How long it takes until it shows whether pages come back: many go at
    /// once, and each has to be read again.
    const COUNTED: u64 = 500 * MS;
    /// The part of the dropped pages that comes back soon if they were in use.
    const RETURNS: u32 = 8;

    pub const fn new() -> Need {
        Need {
            most: [(0, 0); 2],
            began: 0,
            short_for: 0,
            low_for: None,
            seen: 0,
            held: 0,
            grown: 0,
            stuck_for: 0,
            asked: 0,
            is_waiting: false,
            has_found: false,
            found: None,
            come_back: false,
            served_for: 0,
            served: 0,
        }
    }

    /// Someone is short of memory at `now`, with the `counts` of
    /// [`crate::Dropped`].
    pub fn look(&mut self, now: u64, memory: Memory, counts: [u32; 2]) -> Look {
        let Memory {
            all,
            files,
            programs,
        } = memory;
        match now.saturating_sub(self.began) {
            _ if self.began == 0 => self.start(now, memory),
            age if age >= 2 * Self::PERIOD => self.start(now, memory),
            age if age >= Self::PERIOD => {
                self.most = [(files, programs), self.most[0]];
                self.began = now;
            }
            _ if files > self.most[0].0 => {
                self.most[0] = (files, programs);
                self.held = self.held.min(programs);
            }
            _ => {}
        }
        match self.found {
            Some((before, at)) if now.saturating_sub(at) >= Self::COUNTED => {
                let [dropped, returned] = [0, 1].map(|at| counts[at].wrapping_sub(before[at]));
                self.come_back = returned > dropped / Self::RETURNS;
                if !self.come_back {
                    (self.short_for, self.low_for, self.stuck_for) = (0, None, 0);
                }
                self.found = None;
            }
            None if self.has_found => (self.found, self.has_found) = (Some((counts, now)), false),
            _ => {}
        }
        let (had, held) = match self.most {
            [now, before] if now.0 >= before.0 => now,
            [_, before] => before,
        };
        let kept = (all / Self::KEPT).min(had - had / Self::GONE);
        // Reads that are under way take pages for a moment, too. Once programs
        // took that much, a few that come and go again make no difference.
        let few = self.low_for.map_or(0, |_| kept / 8);
        let have_taken = programs.saturating_sub(held) + few >= had - kept;
        let gap = match self.seen {
            0 => 0,
            seen => now.saturating_sub(seen),
        };
        let pause = now.saturating_sub(self.seen.max(self.asked));
        let since = match !self.is_waiting && pause > Self::APART {
            true => gap.saturating_sub(pause),
            false => gap,
        };
        let since = since.min(Self::APART);
        self.seen = now;
        // Nobody could take more while nobody looked.
        self.grown += now.saturating_sub(self.grown).min(gap - since);
        if programs >= self.held + all / Self::GROWN_BY {
            (self.held, self.grown) = (programs, now);
        }
        let grown = now.saturating_sub(self.grown);
        self.low_for = match self.low_for {
            _ if files > kept + few || !have_taken => None,
            None => Some(0),
            Some(low_for) if grown < Self::GROWN => Some(low_for + since),
            Some(low_for) if self.come_back => Some(low_for),
            Some(low_for) => Some(low_for.saturating_sub(since)),
        };
        self.short_for += since;
        if self.low_for.is_none() && self.stuck_for == 0 {
            self.served_for = 0;
        }
        let is_low = self.low_for.is_some_and(|time| time >= Self::LONGEST);
        let is_stuck = self.stuck_for >= Self::STUCK && self.short_for >= Self::TURN;
        let is_over = is_low || is_stuck;
        let is_kept = have_taken && grown < Self::HOLDS;
        let kept = if is_kept { kept } else { 0 };
        Look { kept, is_over }
    }

    fn start(&mut self, now: u64, memory: Memory) {
        *self = Need {
            most: [(memory.files, memory.programs), (0, 0)],
            began: now.max(1),
            held: memory.programs,
            grown: now,
            ..Need::new()
        };
    }

    /// Someone who was short of memory asked for more from `began` until
    /// `now`, and `got` some or nothing. Whoever got nothing asks again, or
    /// calls [`Need::gave_up`].
    pub fn asked(&mut self, began: u64, now: u64, got: bool) {
        let last = match self.asked {
            0 => began,
            asked => asked,
        };
        let time = |from: u64, to: u64| to.saturating_sub(from).min(Self::APART);
        // Between two attempts that got nothing somebody went without, and
        // after one that got some nobody did.
        let (short, enough) = match (got, self.is_waiting) {
            (true, _) => (0, time(last, now)),
            (false, true) => (time(last, now), 0),
            (false, false) => (time(last.max(began), now), time(last, began)),
        };
        self.stuck_for = (self.stuck_for.saturating_sub(enough) + short).min(Self::STUCK_MOST);
        (self.asked, self.is_waiting) = (now, !got);
    }

    /// Someone who got nothing does not ask again.
    pub fn gave_up(&mut self) {
        self.is_waiting = false;
    }

    /// A server or a loop disk has pages of files on their way to it at `now`,
    /// which may go once it took them. Returns whether whoever is short of
    /// memory waits for that rather than end a process, in a round of looks for
    /// memory that began at `began`. A server may never answer, or take one page
    /// after the other for good, so all of them together have [`Need::SERVED`]
    /// each time that memory is short.
    pub fn waits_for_server(&mut self, began: u64, now: u64) -> bool {
        let since = now.saturating_sub(self.served);
        self.served_for = match self.served {
            0 => 0,
            // A round may take longer than that, and is part of the wait.
            served if began.saturating_sub(served) > Self::UNSERVED => 0,
            _ => self.served_for + since.min(Self::SERVED / Self::ROUNDS),
        };
        self.served = now.max(1);
        self.served_for < Self::SERVED
    }

    /// Someone found all the memory they wanted among pages that nobody used.
    /// Then it is not that bad, unless it shows soon that such pages come back.
    pub fn found_enough(&mut self) {
        self.has_found = true;
    }

    /// Swap has plenty of room again, or a process ends.
    pub fn end(&mut self) {
        *self = Need::new();
    }
}
