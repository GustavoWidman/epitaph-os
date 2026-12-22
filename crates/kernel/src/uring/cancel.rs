//! Ending requests before their time.

use alloc::{sync::Arc, vec::Vec};

use abi::{uring::*, Errno};
use uring::cancel::Target;

use super::{request::Request, Result, Ring};
use crate::{sched::Task, syscall::time::deadline_after, uaccess};

impl Ring {
    /// The first request under way that `is_meant`, among those with this
    /// user data if any is given.
    pub(super) fn find(
        &self,
        user_data: Option<u64>,
        is_meant: impl Fn(&Request) -> bool,
    ) -> Option<Arc<Request>> {
        let pending = self.pending.lock();
        let found = pending.named(user_data).find(|request| is_meant(request));
        found.cloned()
    }

    fn find_all(
        &self,
        user_data: Option<u64>,
        is_meant: impl Fn(&Request) -> bool,
    ) -> Vec<Arc<Request>> {
        let pending = self.pending.lock();
        let found = pending.named(user_data).filter(|request| is_meant(request));
        found.cloned().collect()
    }

    /// Ends every request that `is_meant` and can be. Returns whether there
    /// was one.
    pub(super) fn cancel_everything(&self, is_meant: impl Fn(&Request) -> bool) -> bool {
        let meant = self.find_all(None, is_meant);
        for request in &meant {
            let _ = request.cancel();
        }
        !meant.is_empty()
    }

    /// Ends every request of `owner`, the calling thread, that can be, and has
    /// the others end once they can.
    pub(super) fn abandon_everything(&self, owner: &Arc<Task>) {
        for request in self.find_all(None, |request| Arc::ptr_eq(request.owner(), owner)) {
            request.abandon();
        }
    }

    /// Whether anything that `owner` asked for is not over.
    pub(super) fn has_some_of(&self, owner: &Arc<Task>) -> bool {
        let is_its = |request: &Request| Arc::ptr_eq(request.owner(), owner);
        self.has_deferred_of(owner) || self.find(None, is_its).is_some()
    }

    /// Cancels what the arguments of an `ASYNC_CANCEL` or of a synchronous
    /// cancellation say, and returns how many that were if it is to be more
    /// than the first.
    pub(super) fn cancel_meant(&self, flags: u32, user_data: u64, op: u32, fd: i32) -> Result {
        // Held while its address stands for it.
        let mut held = None;
        let target = Target::new(flags, user_data, op as u8, |is_fixed| {
            let file = held.insert(self.file(fd, is_fixed)?);
            Ok(file.id())
        })?;
        // The timeout linked to a request goes when that does.
        let is_meant = |request: &Request| {
            request.op() != Op::LINK_TIMEOUT
                && !request.is_called_off()
                && target.means(&request.known())
        };
        if !target.is_all() {
            let request = self
                .find(target.user_data(), is_meant)
                .ok_or(Errno::ENOENT)?;
            return request.cancel();
        }
        let found = self.find_all(target.user_data(), is_meant).into_iter();
        let called_off = found.filter(|request| request.cancel() != Err(Errno::ENOENT));
        Ok(called_off.count() as u64)
    }

    /// `IORING_REGISTER_SYNC_CANCEL`: cancels, and waits until what could not
    /// be called off at once is over.
    pub(super) fn cancel_and_wait(&self, address: u64) -> Result {
        let request: SyncCancelReg = uaccess::read(address)?;
        if request.pad != [0; 7] || request.pad2 != [0; 3] {
            return Err(Errno::EINVAL);
        }
        let spec = request.timeout;
        let deadline = match (spec.tv_sec, spec.tv_nsec) {
            (-1, -1) => None,
            (seconds, nanos) => {
                let nanos = u32::try_from(nanos).map_err(|_| Errno::EINVAL)?;
                let seconds = u64::try_from(seconds).map_err(|_| Errno::EINVAL)?;
                Some(deadline_after(core::time::Duration::new(seconds, nanos)))
            }
        };
        let cancel = || {
            self.cancel_meant(
                request.flags,
                request.addr,
                request.opcode.into(),
                request.fd,
            )
        };
        let mut has_waited = false;
        loop {
            let posted = self.completions.posted();
            match cancel() {
                Err(Errno::EALREADY) => has_waited = true,
                Err(Errno::ENOENT) if has_waited => return Ok(0),
                result if has_waited => return result.map(|_| 0),
                result => return result,
            }
            let waited = self.wait_for_more(posted, deadline)?;
            self.do_work();
            waited.ok_or(Errno::ETIME)?;
        }
    }
}
