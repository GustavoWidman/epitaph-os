//! How many namespaces of each kind each user has, and how many they may.

use alloc::collections::BTreeMap;

use lock::Mutex;

/// The kinds of namespaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum NsKind {
    User,
    Pid,
    Uts,
    Ipc,
    Net,
    Mount,
    Cgroup,
    Time,
}

impl NsKind {
    pub const ALL: [NsKind; 8] = [
        NsKind::User,
        NsKind::Pid,
        NsKind::Uts,
        NsKind::Ipc,
        NsKind::Net,
        NsKind::Mount,
        NsKind::Cgroup,
        NsKind::Time,
    ];
}

/// The namespaces that users of one user namespace made, with those made in
/// the user namespaces they own.
pub(crate) struct Quotas(Mutex<State>);

struct State {
    /// What `/proc/sys/user/max_<kind>_namespaces` says, for each user.
    limits: [u32; NsKind::ALL.len()],
    used: BTreeMap<(NsKind, u32), u32>,
    /// The initial namespace accounts for every live namespace. Keep only
    /// the id, kind and owning user namespace so a listing pins nothing.
    live: BTreeMap<u64, (NsKind, u64)>,
}

impl Quotas {
    pub(crate) const fn new() -> Quotas {
        Quotas(Mutex::new(State {
            limits: [i32::MAX as u32; NsKind::ALL.len()],
            used: BTreeMap::new(),
            live: BTreeMap::new(),
        }))
    }

    #[cfg(feature = "ktest")]
    pub(crate) fn while_locked<T>(&self, f: impl FnOnce() -> T) -> T {
        let _held = self.0.lock();
        f()
    }

    pub(crate) fn record(&self, id: u64, kind: NsKind, owner: u64) {
        self.0.lock().live.insert(id, (kind, owner));
    }

    pub(crate) fn forget(&self, id: u64) {
        self.0.lock().live.remove(&id);
    }

    pub(crate) fn next(&self, after: u64) -> Option<(u64, NsKind, u64)> {
        let first = after.checked_add(1)?;
        let state = self.0.lock();
        let (&id, &(kind, owner)) = state.live.range(first..).next()?;
        Some((id, kind, owner))
    }

    pub(crate) fn limit(&self, kind: NsKind) -> u32 {
        self.0.lock().limits[kind as usize]
    }

    pub(crate) fn set_limit(&self, kind: NsKind, limit: u32) {
        self.0.lock().limits[kind as usize] = limit;
    }

    /// Counts one more for `uid`, unless that takes it past the limit.
    pub(crate) fn take(&self, kind: NsKind, uid: u32) -> bool {
        let mut state = self.0.lock();
        let limit = state.limits[kind as usize];
        let used = state.used.entry((kind, uid)).or_default();
        if *used >= limit {
            return false;
        }
        *used += 1;
        true
    }

    /// Counts one more for `uid`, who has it whatever the limit is.
    pub(crate) fn add(&self, kind: NsKind, uid: u32) {
        *self.0.lock().used.entry((kind, uid)).or_default() += 1;
    }

    pub(crate) fn give_back(&self, kind: NsKind, uid: u32) {
        let mut state = self.0.lock();
        if let Some(used) = state.used.get_mut(&(kind, uid)) {
            *used -= 1;
            if *used == 0 {
                state.used.remove(&(kind, uid));
            }
        }
    }
}
