//! The keyrings a thread has.

use alloc::sync::Arc;

use cred::Cred;

use crate::key::Key;

/// The keyrings of a thread, whose keys and those in them it possesses.
/// Whether a thread has one of its own depends on whether it asked for one.
#[derive(Default)]
pub struct Held {
    pub(crate) thread: Option<Arc<Key>>,
    pub(crate) process: Option<Arc<Key>>,
    pub(crate) session: Option<Arc<Key>>,
    /// The `KEY_REQKEY_DEFL_*` number of the keyring for keys that programs
    /// make on request.
    pub(crate) default: i32,
}

impl Held {
    pub fn is_empty(&self) -> bool {
        [&self.thread, &self.process, &self.session]
            .into_iter()
            .all(Option::is_none)
    }

    /// The keyrings the first thread of a new process starts with: the
    /// session's.
    pub fn for_process(&self) -> Held {
        Held {
            thread: None,
            process: None,
            session: self.session.clone(),
            default: self.default,
        }
    }

    /// `execve` takes the thread's and the process's keyring away.
    pub fn exec(&mut self) {
        *self = self.for_process();
    }

    /// The thread's keyring belongs to who it acts as on files.
    pub fn follow(&self, cred: &Cred) {
        if let Some(ring) = &self.thread {
            let mut body = ring.body.lock();
            (body.uid, body.gid) = (cred.fsuid, cred.fsgid);
        }
    }

    /// Whether a child with `cred` may give its session keyring `ring` to
    /// its parent, which has these and `parent` for its credentials: both
    /// and what keyrings they have belong to one user.
    pub fn takes_session(&self, parent: &Cred, ring: &Key, cred: &Cred) -> bool {
        let owned = |key: &Key| key.body.lock().uid == cred.euid;
        [parent.uid, parent.euid, parent.suid] == [cred.euid; 3]
            && [parent.gid, parent.egid, parent.sgid] == [cred.egid; 3]
            && self.session.as_deref().is_none_or(owned)
            && owned(ring)
    }

    /// Whether `ring` is the session keyring.
    pub fn is_session(&self, ring: &Arc<Key>) -> bool {
        self.session
            .as_ref()
            .is_some_and(|session| Arc::ptr_eq(session, ring))
    }

    pub fn set_session(&mut self, ring: Arc<Key>) {
        self.session = Some(ring);
    }
}
