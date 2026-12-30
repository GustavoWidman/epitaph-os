//! What `io_uring_setup` is asked for: the sizes of a ring, where each part
//! of it lies in the memory that the program and the kernel share, and which
//! flags go together.

use abi::{uring::*, Errno, Pod};

/// The most submission entries a ring has.
pub const MAX_ENTRIES: u32 = 32768;
/// The most completion entries a ring has.
pub const MAX_CQ_ENTRIES: u32 = 2 * MAX_ENTRIES;

const PAGE: u64 = 4096;
/// Parts that the two sides write at different times are this far apart.
const LINE: u64 = 64;

/// The flags this kernel takes.
pub const FLAGS: u32 = IORING_SETUP_IOPOLL
    | IORING_SETUP_SQPOLL
    | IORING_SETUP_SQ_AFF
    | IORING_SETUP_CQSIZE
    | IORING_SETUP_CLAMP
    | IORING_SETUP_ATTACH_WQ
    | IORING_SETUP_R_DISABLED
    | IORING_SETUP_SUBMIT_ALL
    | IORING_SETUP_COOP_TASKRUN
    | IORING_SETUP_TASKRUN_FLAG
    | IORING_SETUP_SQE128
    | IORING_SETUP_SQE_MIXED
    | IORING_SETUP_CQE32
    | IORING_SETUP_SINGLE_ISSUER
    | IORING_SETUP_DEFER_TASKRUN
    | IORING_SETUP_NO_MMAP
    | IORING_SETUP_REGISTERED_FD_ONLY
    | IORING_SETUP_NO_SQARRAY;

/// Where the fields of the first shared area lie. The completion entries come
/// after them, and then the index array of the submission queue.
pub mod at {
    use super::LINE;

    pub const SQ_HEAD: u64 = 0;
    pub const SQ_TAIL: u64 = LINE;
    pub const CQ_HEAD: u64 = 2 * LINE;
    pub const CQ_TAIL: u64 = 3 * LINE;
    pub const SQ_MASK: u64 = 4 * LINE;
    pub const SQ_ENTRIES: u64 = SQ_MASK + 4;
    pub const CQ_MASK: u64 = SQ_MASK + 8;
    pub const CQ_ENTRIES: u64 = SQ_MASK + 12;
    pub const SQ_FLAGS: u64 = 5 * LINE;
    pub const SQ_DROPPED: u64 = SQ_FLAGS + 4;
    pub const CQ_FLAGS: u64 = SQ_FLAGS + 8;
    pub const CQ_OVERFLOW: u64 = SQ_FLAGS + 12;
    pub const CQES: u64 = 6 * LINE;
}

/// The sizes of a ring and where its parts lie.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    pub flags: u32,
    pub sq_entries: u32,
    pub cq_entries: u32,
}

impl Layout {
    /// For a program that asks for `entries` submission entries and `params`.
    pub fn new(entries: u32, params: &Params) -> Result<Layout, Errno> {
        check_flags(params)?;
        let flags = params.flags;
        let clamp = flags & IORING_SETUP_CLAMP != 0;
        let sized = |wanted: u32, most: u32| match wanted {
            0 => Err(Errno::EINVAL),
            wanted if wanted > most && !clamp => Err(Errno::EINVAL),
            wanted => Ok(wanted.min(most).next_power_of_two()),
        };
        let sq_entries = sized(entries, MAX_ENTRIES)?;
        let cq_entries = match flags & IORING_SETUP_CQSIZE {
            0 => 2 * sq_entries,
            _ => sized(params.cq_entries, MAX_CQ_ENTRIES)?,
        };
        if flags & IORING_SETUP_SQE_MIXED != 0 && sq_entries < 2 {
            return Err(Errno::EOVERFLOW);
        }
        if cq_entries < sq_entries {
            return Err(Errno::EINVAL);
        }
        Ok(Layout {
            flags,
            sq_entries,
            cq_entries,
        })
    }

    /// The one with these flags and sizes, if [`Layout::new`] makes any such.
    pub fn again(flags: u32, sq_entries: u32, cq_entries: u32) -> Option<Layout> {
        let params = Params {
            flags: flags | IORING_SETUP_CQSIZE,
            cq_entries,
            ..Params::zeroed()
        };
        let layout = Layout {
            flags,
            ..Layout::new(sq_entries, &params).ok()?
        };
        // Neither was made to fit.
        let is_same = (layout.sq_entries, layout.cq_entries) == (sq_entries, cq_entries);
        is_same.then_some(layout)
    }

    fn has(&self, flag: u32) -> bool {
        self.flags & flag != 0
    }

    /// The bytes of a submission entry.
    pub fn sqe_size(&self) -> u64 {
        match self.has(IORING_SETUP_SQE128) {
            true => 128,
            false => 64,
        }
    }

    /// The bytes of a completion entry.
    pub fn cqe_size(&self) -> u64 {
        match self.has(IORING_SETUP_CQE32) {
            true => 32,
            false => 16,
        }
    }

    /// Where the entry of submission `index` lies among them.
    pub fn sqe(&self, index: u32) -> u64 {
        u64::from(index & (self.sq_entries - 1)) * self.sqe_size()
    }

    /// Where the entry of completion `index` lies in the first area.
    pub fn cqe(&self, index: u32) -> u64 {
        at::CQES + u64::from(index & (self.cq_entries - 1)) * self.cqe_size()
    }

    /// Where the index array lies, `None` for a ring without one.
    pub fn array(&self) -> Option<u64> {
        let end = at::CQES + u64::from(self.cq_entries) * self.cqe_size();
        (!self.has(IORING_SETUP_NO_SQARRAY)).then_some(end)
    }

    /// Where the index of submission `index` lies in the first area.
    pub fn slot(&self, index: u32) -> Option<u64> {
        let slot = u64::from(index & (self.sq_entries - 1)) * 4;
        self.array().map(|array| array + slot)
    }

    /// The pages of the first area, which both rings share.
    pub fn ring_pages(&self) -> usize {
        let cqes = at::CQES + u64::from(self.cq_entries) * self.cqe_size();
        let array = self.array().map_or(0, |_| u64::from(self.sq_entries) * 4);
        (cqes + array).div_ceil(PAGE) as usize
    }

    /// The pages of the submission entries.
    pub fn sqe_pages(&self) -> usize {
        (u64::from(self.sq_entries) * self.sqe_size()).div_ceil(PAGE) as usize
    }

    /// Fills in what `io_uring_setup` returns.
    pub fn describe(&self, params: &mut Params) {
        params.sq_entries = self.sq_entries;
        params.cq_entries = self.cq_entries;
        params.features = FEATURES;
        params.sq_off = SqOffsets {
            head: at::SQ_HEAD as u32,
            tail: at::SQ_TAIL as u32,
            ring_mask: at::SQ_MASK as u32,
            ring_entries: at::SQ_ENTRIES as u32,
            flags: at::SQ_FLAGS as u32,
            dropped: at::SQ_DROPPED as u32,
            array: self.array().unwrap_or(0) as u32,
            resv1: 0,
            user_addr: params.sq_off.user_addr,
        };
        params.cq_off = CqOffsets {
            head: at::CQ_HEAD as u32,
            tail: at::CQ_TAIL as u32,
            ring_mask: at::CQ_MASK as u32,
            ring_entries: at::CQ_ENTRIES as u32,
            overflow: at::CQ_OVERFLOW as u32,
            cqes: at::CQES as u32,
            flags: at::CQ_FLAGS as u32,
            resv1: 0,
            user_addr: params.cq_off.user_addr,
        };
    }
}

/// What a program may count on.
pub const FEATURES: u32 = IORING_FEAT_SINGLE_MMAP
    | IORING_FEAT_NODROP
    | IORING_FEAT_SUBMIT_STABLE
    | IORING_FEAT_RW_CUR_POS
    | IORING_FEAT_CUR_PERSONALITY
    | IORING_FEAT_FAST_POLL
    | IORING_FEAT_POLL_32BITS
    | IORING_FEAT_SQPOLL_NONFIXED
    | IORING_FEAT_EXT_ARG
    | IORING_FEAT_NATIVE_WORKERS
    | IORING_FEAT_RSRC_TAGS
    | IORING_FEAT_CQE_SKIP
    | IORING_FEAT_LINKED_FILE
    | IORING_FEAT_REG_REG_RING
    | IORING_FEAT_RECVSEND_BUNDLE
    | IORING_FEAT_MIN_TIMEOUT
    | IORING_FEAT_NO_IOWAIT;

fn check_flags(params: &Params) -> Result<(), Errno> {
    let flags = params.flags;
    let has = |flag: u32| flags & flag != 0;
    let cooperates = has(IORING_SETUP_COOP_TASKRUN) || has(IORING_SETUP_DEFER_TASKRUN);
    let wrong = params.resv != [0; 3]
        || flags & !FLAGS != 0
        || has(IORING_SETUP_SQE128) && has(IORING_SETUP_SQE_MIXED)
        || has(IORING_SETUP_SQPOLL) && (cooperates || has(IORING_SETUP_TASKRUN_FLAG))
        || has(IORING_SETUP_TASKRUN_FLAG) && !cooperates
        || has(IORING_SETUP_DEFER_TASKRUN) && !has(IORING_SETUP_SINGLE_ISSUER)
        || has(IORING_SETUP_REGISTERED_FD_ONLY) && !has(IORING_SETUP_NO_MMAP)
        || has(IORING_SETUP_SQ_AFF) && !has(IORING_SETUP_SQPOLL);
    match wrong {
        true => Err(Errno::EINVAL),
        false => Ok(()),
    }
}

/// How many entries a program has put in the submission queue, by the `tail`
/// it wrote, where the kernel has taken those before `head`.
pub fn submitted(head: u32, tail: u32, entries: u32) -> u32 {
    // Whatever it wrote there, a ring holds no more than its entries.
    tail.wrapping_sub(head).min(entries)
}

/// How many completion entries the program has not taken, by the `head` it
/// wrote.
pub fn unread(head: u32, tail: u32, entries: u32) -> u32 {
    tail.wrapping_sub(head).min(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry;
    use handover::{parts::IoRing, section::Section};

    fn asked(flags: u32, cq_entries: u32) -> Params {
        Params {
            flags,
            cq_entries,
            ..Params::zeroed()
        }
    }

    fn sizes(entries: u32, params: Params) -> Result<(u32, u32), Errno> {
        Layout::new(entries, &params).map(|layout| (layout.sq_entries, layout.cq_entries))
    }

    #[test]
    fn sizes_are_powers_of_two() {
        assert_eq!(sizes(1, asked(0, 0)), Ok((1, 2)));
        assert_eq!(sizes(5, asked(0, 0)), Ok((8, 16)));
        assert_eq!(sizes(0, asked(0, 0)), Err(Errno::EINVAL));
        assert_eq!(sizes(32769, asked(0, 0)), Err(Errno::EINVAL));
        let clamp = asked(IORING_SETUP_CLAMP, 0);
        assert_eq!(sizes(u32::MAX, clamp), Ok((32768, 65536)));
        assert_eq!(sizes(8, asked(IORING_SETUP_CQSIZE, 100)), Ok((8, 128)));
        assert_eq!(sizes(8, asked(IORING_SETUP_CQSIZE, 4)), Err(Errno::EINVAL));
        assert_eq!(sizes(8, asked(IORING_SETUP_CQSIZE, 0)), Err(Errno::EINVAL));
        let much = asked(IORING_SETUP_CQSIZE | IORING_SETUP_CLAMP, u32::MAX);
        assert_eq!(sizes(8, much), Ok((8, 65536)));
    }

    #[test]
    fn flags_that_do_not_go_together() {
        for flags in [
            IORING_SETUP_SQ_AFF,
            IORING_SETUP_DEFER_TASKRUN,
            IORING_SETUP_TASKRUN_FLAG,
            IORING_SETUP_SQPOLL | IORING_SETUP_COOP_TASKRUN,
            IORING_SETUP_SQPOLL | IORING_SETUP_SINGLE_ISSUER | IORING_SETUP_DEFER_TASKRUN,
            IORING_SETUP_REGISTERED_FD_ONLY,
            IORING_SETUP_CQE_MIXED,
            1 << 31,
        ] {
            assert_eq!(sizes(8, asked(flags, 0)), Err(Errno::EINVAL), "{flags:#x}");
        }
        let mut reserved = asked(0, 0);
        reserved.resv[1] = 1;
        assert_eq!(sizes(8, reserved), Err(Errno::EINVAL));
    }

    #[test]
    fn a_layout_comes_back() {
        for flags in [0, IORING_SETUP_CQSIZE, IORING_SETUP_CLAMP] {
            let layout = Layout::new(5, &asked(flags, 100)).unwrap();
            let again = Layout::again(flags, layout.sq_entries, layout.cq_entries);
            assert_eq!(again, Some(layout));
        }
        let clamp = IORING_SETUP_CLAMP;
        for (flags, sq_entries, cq_entries) in [
            (0, 0, 8),
            (0, 5, 16),
            (0, 8, 15),
            (0, 8, 4),
            (clamp, 65536, 65536),
            (clamp, 8, 131_072),
            (1 << 31, 8, 16),
            (IORING_SETUP_DEFER_TASKRUN, 8, 16),
        ] {
            assert_eq!(Layout::again(flags, sq_entries, cq_entries), None);
        }
    }

    /// A program that goes on with the next kernel goes on with all of this,
    /// so whoever changes it raises the version of the section.
    #[test]
    fn the_next_kernel_has_the_same_rings() {
        let operations = Op::ALL.iter().filter(|(_, op)| entry::rules(*op).is_some());
        let operations = operations.fold(0, |all, (_, op)| all | 1_u64 << *op as u32);
        let sizes = [0, IORING_SETUP_SQE128 | IORING_SETUP_CQE32].map(|flags| {
            let layout = Layout::new(8, &asked(flags, 0)).unwrap();
            (layout.sqe_size(), layout.cqe_size(), layout.array())
        });
        let words = [
            at::SQ_HEAD,
            at::SQ_TAIL,
            at::CQ_HEAD,
            at::CQ_TAIL,
            at::SQ_MASK,
            at::SQ_ENTRIES,
            at::CQ_MASK,
            at::CQ_ENTRIES,
            at::SQ_FLAGS,
            at::SQ_DROPPED,
            at::CQ_FLAGS,
            at::CQ_OVERFLOW,
            at::CQES,
        ];
        assert_eq!(IoRing::VERSION, 1);
        assert_eq!(
            (FLAGS, FEATURES, operations),
            (0x9_ffff, 0x2_ffff, 0xfbff_ffff_ffff_ffff)
        );
        assert_eq!(sizes, [(64, 16, Some(640)), (128, 32, Some(896))]);
        let wanted = [0, 64, 128, 192, 256, 260, 264, 268, 320, 324, 328, 332, 384];
        assert_eq!(words, wanted);
    }

    /// No entry crosses a page, and no two parts share a byte.
    #[test]
    fn parts_lie_apart() {
        for flags in [0, IORING_SETUP_CQE32 | IORING_SETUP_SQE128] {
            for entries in [1, 7, 64, 4096, 32768] {
                let layout = Layout::new(entries, &asked(flags, 0)).unwrap();
                let pages = layout.ring_pages() as u64 * PAGE;
                for at in 0..layout.cq_entries {
                    let start = layout.cqe(at);
                    let end = start + layout.cqe_size();
                    assert!(start >= at::CQES && end <= layout.array().unwrap());
                    assert_eq!(start / PAGE, (end - 1) / PAGE);
                }
                let last = layout.slot(layout.sq_entries - 1).unwrap();
                assert!(last + 4 <= pages);
                let last = layout.sqe(layout.sq_entries - 1) + layout.sqe_size();
                assert!(last <= layout.sqe_pages() as u64 * PAGE);
                assert_eq!(layout.sqe(layout.sq_entries), 0);
            }
        }
    }

    #[test]
    fn a_ring_without_an_array() {
        let layout = Layout::new(8, &asked(IORING_SETUP_NO_SQARRAY, 0)).unwrap();
        assert_eq!((layout.array(), layout.slot(3)), (None, None));
        let mut params = asked(IORING_SETUP_NO_SQARRAY, 0);
        layout.describe(&mut params);
        assert_eq!((params.sq_entries, params.sq_off.array), (8, 0));
    }

    /// Both indexes are the program's to write.
    #[test]
    fn counts_stay_within_the_ring() {
        assert_eq!(submitted(u32::MAX, 2, 8), 3);
        assert_eq!(submitted(5, 4, 8), 8);
        assert_eq!(unread(4, 4, 16), 0);
        assert_eq!(unread(100, 4, 16), 16);
    }
}
