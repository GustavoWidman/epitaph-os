//! What `kcmp` tells of two threads: whether they have something in common.

use alloc::sync::Arc;

use super::Thread;

/// What threads may share.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shared {
    Memory,
    Files,
    Fs,
    Io,
    SignalHandlers,
    /// The list of semaphore operations to take back.
    Undo,
}

fn address<T>(object: Option<&Arc<T>>) -> usize {
    object.map_or(0, |object| Arc::as_ptr(object) as usize)
}

impl Thread {
    /// The address of the thread's `shared`, 0 for none.
    pub fn identity(&self, shared: Shared) -> usize {
        let resources = self.resources.peek();
        match shared {
            Shared::Io => address(self.io_context.get()),
            Shared::Memory => address(resources.mm.as_deref()),
            Shared::Files => address(resources.files.as_ref()),
            Shared::Fs => address(resources.fs.as_ref()),
            Shared::Undo => address(resources.undo.as_ref()),
            Shared::SignalHandlers => address(Some(&self.process.signal_handlers())),
        }
    }
}
