//! `io_uring_setup`, and the mapping of what it made.

use alloc::{
    collections::BTreeMap,
    sync::{Arc, Weak},
};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use abi::{uring::*, Errno, OpenFlags, Personality};
use cred::Capability;
use uring::setup::{at, Layout};
use vfs::OpenFile;

use super::{
    completion::Completions,
    memory::Area,
    poller::{self, Poller},
    register::register_ring,
    resources::Table,
    Left, Result, Ring, RingFile, Room, Stock, User,
};
use crate::{
    mm::user::KernelPages,
    percpu::{self, CpuSet, MAX_CPUS},
    poll::Head,
    process::{self, capable, cred, current},
    sched,
    sync::IrqSpinLock,
    syscall::between_steps,
    uaccess,
};

/// `/proc/sys/kernel/io_uring_disabled`: 0 lets everyone make rings, 1 those
/// with `CAP_SYS_ADMIN` or in the group below, 2 nobody.
pub static DISABLED: AtomicU32 = AtomicU32::new(0);
/// `/proc/sys/kernel/io_uring_group`, -1 for none.
pub static GROUP: AtomicU32 = AtomicU32::new(u32::MAX);

/// How long a poller looks for more if the program does not say, in
/// milliseconds.
const PATIENCE: u32 = 1000;

fn check_allowed() -> Result<()> {
    let allowed = match DISABLED.load(Ordering::Relaxed) {
        0 => true,
        1 => {
            let group = GROUP.load(Ordering::Relaxed);
            capable(Capability::SysAdmin) || group != u32::MAX && cred().in_group(group)
        }
        _ => false,
    };
    match allowed {
        true => Ok(()),
        false => Err(Errno::EPERM),
    }
}

pub fn io_uring_setup(entries: u32, address: u64) -> Result {
    check_allowed()?;
    let mut params: Params = uaccess::read(address)?;
    let layout = Layout::new(entries, &params)?;
    let ring = Ring::new(layout, &params)?;
    let file = OpenFile::anonymous(Arc::new(RingFile(ring.clone())), OpenFlags::O_RDWR)?;
    layout.describe(&mut params);
    uaccess::write(address, &params)?;
    current().thread().rings.remember(&ring);
    if layout.flags & IORING_SETUP_REGISTERED_FD_ONLY != 0 {
        return register_ring(file, None).map(u64::from);
    }
    Ok(process::install(file, true)? as u64)
}

impl Ring {
    fn new(layout: Layout, params: &Params) -> Result<Arc<Ring>> {
        let is_own = layout.flags & IORING_SETUP_NO_MMAP != 0;
        let (ring_pages, sqe_pages) = (layout.ring_pages(), layout.sqe_pages());
        let user = User::of_caller();
        let room = Room::take(&user, Ring::bytes(ring_pages + sqe_pages))?;
        let (rings, sqes) = match is_own {
            true => (
                Area::of_user(params.cq_off.user_addr, ring_pages)?,
                Area::of_user(params.sq_off.user_addr, sqe_pages)?,
            ),
            false => (Area::new(ring_pages)?, Area::new(sqe_pages)?),
        };
        between_steps()?;
        for (word, value) in [
            (at::SQ_HEAD, 0),
            (at::SQ_TAIL, 0),
            (at::CQ_HEAD, 0),
            (at::CQ_TAIL, 0),
            (at::SQ_MASK, layout.sq_entries - 1),
            (at::SQ_ENTRIES, layout.sq_entries),
            (at::CQ_MASK, layout.cq_entries - 1),
            (at::CQ_ENTRIES, layout.cq_entries),
            (at::SQ_FLAGS, 0),
            (at::SQ_DROPPED, 0),
            (at::CQ_FLAGS, 0),
            (at::CQ_OVERFLOW, 0),
        ] {
            rings.word(word).store(value, Ordering::Relaxed);
        }
        let is_enabled = layout.flags & IORING_SETUP_R_DISABLED == 0;
        let issuer = match is_enabled {
            true => Arc::downgrade(&sched::current()),
            false => Weak::new(),
        };
        let (poller, cred) = match poller_for(params)? {
            None => (None, None),
            Some((poller, true)) => (Some(poller), None),
            // What made the poller may have been allowed more.
            Some((poller, false)) => (Some(poller), Some(current().thread().cred())),
        };
        let personality = current().thread().personality();
        let mut ring = Ring::bare(personality, layout, (rings, sqes), &user, room);
        ring.is_enabled = AtomicBool::new(is_enabled);
        ring.issuer = IrqSpinLock::new(issuer);
        ring.poller = poller;
        ring.cred = cred.map(Into::into);
        let ring = Arc::new(ring);
        if let Some(poller) = &ring.poller {
            let patience = match params.sq_thread_idle {
                0 => PATIENCE,
                patience => patience,
            };
            poller.add(&ring, patience);
        }
        Ok(ring)
    }

    /// The ring with this memory of which `user` has nothing else yet, and which
    /// nobody may submit to.
    pub(super) fn bare(
        abi: Personality,
        layout: Layout,
        (rings, sqes): (Area, Area),
        user: &Arc<User>,
        room: Room,
    ) -> Ring {
        Ring {
            abi,
            layout,
            rings,
            sqes,
            submissions: IrqSpinLock::new(Default::default()),
            completions: Completions::new(user),
            head: Arc::new(Head::new()),
            is_watched: AtomicBool::new(false),
            pending: IrqSpinLock::new(Default::default()),
            unfinished: AtomicU32::new(0),
            drain: IrqSpinLock::new(Default::default()),
            is_draining: AtomicBool::new(false),
            left: IrqSpinLock::new(Left::default()),
            files: IrqSpinLock::new(Table::new()),
            buffers: IrqSpinLock::new(Table::new()),
            groups: IrqSpinLock::new(BTreeMap::new()),
            announcer: IrqSpinLock::new(None),
            has_listeners: AtomicBool::new(false),
            limits: IrqSpinLock::new(None),
            counted: IrqSpinLock::new(Default::default()),
            is_enabled: AtomicBool::new(false),
            is_restricted: AtomicBool::new(false),
            personalities: IrqSpinLock::new(BTreeMap::new()).into(),
            issuer: IrqSpinLock::new(Weak::new()),
            poller: None,
            cred: None,
            is_closed: AtomicBool::new(false),
            stock: Stock::new(user),
            user: user.clone(),
            _room: room,
        }
    }
}

/// The poller that a ring made with `params` has, and whether that was made
/// for it rather than for the ring that they name.
fn poller_for(params: &Params) -> Result<Option<(Arc<Poller>, bool)>> {
    let has = |flag: u32| params.flags & flag != 0;
    let other = match has(IORING_SETUP_ATTACH_WQ) {
        false => None,
        true => {
            let file = process::file(params.wq_fd as i32);
            let file = file.map_err(|_| Errno::ENXIO)?;
            Some(RingFile::of(&file).ok_or(Errno::EINVAL)?)
        }
    };
    if !has(IORING_SETUP_SQPOLL) {
        return Ok(None);
    }
    if let Some(other) = other {
        if let Some(poller) = poller::of(&other)? {
            return Ok(Some((poller, false)));
        }
    }
    let cpus = match has(IORING_SETUP_SQ_AFF) {
        false => CpuSet::ALL,
        true => {
            let cpu = params.sq_thread_cpu as usize;
            let allowed = sched::current().granted().intersect(percpu::online());
            if cpu >= MAX_CPUS || !allowed.contains(cpu) {
                return Err(Errno::EINVAL);
            }
            CpuSet(1 << cpu)
        }
    };
    Ok(Some((Poller::start(cpus)?, true)))
}

/// The memory of the ring that `file` is, at `offset`, to be mapped; `None` if
/// it is no ring.
pub fn map(file: &OpenFile, offset: u64) -> Result<Option<Arc<KernelPages>>> {
    let Some(ring) = RingFile::of(file) else {
        return Ok(None);
    };
    let has_mapping = !ring.has(IORING_SETUP_NO_MMAP);
    let pages = match offset & IORING_OFF_MMAP_MASK {
        IORING_OFF_SQ_RING | IORING_OFF_CQ_RING if has_mapping => ring.rings.pages().clone(),
        IORING_OFF_SQES if has_mapping => ring.sqes.pages().clone(),
        IORING_OFF_PBUF_RING => {
            let id = (offset & !IORING_OFF_MMAP_MASK) >> IORING_OFF_PBUF_SHIFT;
            let group = ring.groups.lock().get(&(id as u16)).cloned();
            let group = group.filter(|group| group.is_mapped);
            group.and_then(|group| group.pages()).ok_or(Errno::EINVAL)?
        }
        _ => return Err(Errno::EINVAL),
    };
    Ok(Some(pages))
}
