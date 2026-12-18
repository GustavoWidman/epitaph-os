//! Type=idle children share a socket pair. Closing the manager's end
//! releases them all. A byte in the other direction asks for early release.

use super::*;

pub(super) struct Idle {
    pub manager: OwnedFd,
    child: OwnedFd,
    watch: Option<u64>,
}

impl Init {
    pub(super) fn prepare_idle(&mut self) {
        if self.idle.is_none() && self.manager.has_jobs() {
            // Keeping the console tidy is optional. Failure to allocate the
            // sockets must never prevent the program from starting.
            if let Ok((manager, child)) = sys::socket_pair(libc::SOCK_STREAM | libc::SOCK_NONBLOCK)
            {
                self.idle = Some(Idle {
                    manager,
                    child,
                    watch: None,
                });
            }
        }
    }

    /// Every fork drops its copy of the manager's end before it can wait.
    pub(super) fn take_idle(&mut self) -> Option<OwnedFd> {
        let idle = self.idle.take()?;
        if let Some(token) = idle.watch {
            self.sources.remove(&token);
        }
        Some(idle.child)
    }

    pub(super) fn update_idle(&mut self) {
        if self.log.hide_status && !self.manager.uses_console(self.console.as_deref()) {
            self.log.hide_status = false;
        }
        let Some(idle) = &self.idle else { return };
        if !self.manager.has_jobs() {
            drop(self.take_idle());
        } else if idle.watch.is_none() && self.manager.uses_console(self.console.as_deref()) {
            // Like systemd, listen for timeout requests only when a unit
            // needs the console. Otherwise each child has its own timeout.
            let watch = self.add_or_say(Source::Idle);
            self.idle.as_mut().expect("still open").watch = watch;
        }
    }
}
